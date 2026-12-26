// Package continuedev reads Continue's local chat session store.
//
// Continue resolves its global directory from CONTINUE_GLOBAL_DIR when
// non-blank, otherwise ~/.continue, and stores one JSON document per session
// under <global-dir>/sessions/<session-id>.json (plus optional bounded
// .json.zst/.json.zstd compressed variants and a sessions.json metadata index).
// The index supplies dateCreated (epoch-milliseconds string) for the session
// start bound; the session file mtime supplies the end bound and the fallback
// timestamp for every turn/action because Continue persists no per-message
// timestamps or tool durations.
//
// Prompt-secret scanning is limited to visible human user text in root
// sessions (Continue persists no parent/subagent session lineage): only
// user-role text content is scanned. Compaction items carrying
// conversationSummary, the synthetic "continue" user turn Continue inserts
// immediately after compaction, contextItems, editorState duplicates,
// promptLogs, images, system/thinking roles, assistant text/reasoning, tool
// arguments' file contents/edit hunks, tool results/outputs, and raw JSON
// payloads are never prompt-scanned or emitted as prompt text.
//
// Assistant toolCalls and toolCallStates become classified actions with call
// IDs (Continue's built-in Bash/Read/Write/Edit/MultiEdit/Fetch/Search/List/
// AskQuestion/Skills/Diff/Checklist/CheckBackgroundJob/Exit/ReportFailure/
// UploadArtifact/Subagent/Status tools and MCP tool identities). Completed
// states (done/errored/canceled) pair call/result actions; generated,
// generating, and calling states emit call-only actions. Legacy standalone
// tool-role messages pair results by call ID and are deduplicated against
// toolCallStates. Bash output text supplies exit-code fallback from
// "Command failed with exit code N" and "Error (exit code N):" forms,
// foreground successes emit exit 0, errored/canceled results emit exit 1, and
// background/timeout acknowledgements invent no exit code. Tool outputs and
// file contents are never emitted.
//
// Assistant usage turns are preferred when present; cumulative session usage
// is only an aggregate session_rollup fallback (never double-counted), and
// sessions without any usage emit a zero-token session_rollup with model and
// tool-call metadata. Continue's normalized usage (promptTokens) and its
// openai-adapters raw Anthropic/Vercel-shaped usage (cache_read_tokens/
// cache_write_tokens in prompt_tokens_details) report cache reads/writes
// separately from fresh prompt tokens, so those are not subtracted; standard
// OpenAI-shaped prompt_tokens_details.cached_tokens (without cache_read_tokens)
// is a subset of prompt_tokens and is subtracted to derive fresh input.
// Symlinked/non-regular artifacts and roots are refused and malformed
// artifacts emit content-free diagnostics.
package continuedev

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

const slug = "continue"

const (
	maxSessions     = 2000
	maxHistoryItems = 20_000
	maxTurns        = 2000
	maxActions      = 5000
	maxSessionBytes = 32 * 1024 * 1024
	maxIndexBytes   = 8 * 1024 * 1024
)

var continueExitCodeRe = regexp.MustCompile(`(?i)(?:command failed with exit code|background command failed with exit code|error \(exit code)\s+(-?\d+)`)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	root := continueSessionsDir()
	return root != "" && realDir(root)
}

// continueHomeDir mirrors Continue CLI getSessionDir: CONTINUE_GLOBAL_DIR
// (when non-blank) wins verbatim, otherwise ~/.continue from the OS home dir.
// Leading tildes in CONTINUE_GLOBAL_DIR are not expanded by the host and are
// not expanded here.
func continueHomeDir() string {
	if configured := strings.TrimSpace(os.Getenv("CONTINUE_GLOBAL_DIR")); configured != "" {
		return filepath.Clean(configured)
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		home = strings.TrimSpace(os.Getenv("HOME"))
		if home == "" {
			home = strings.TrimSpace(os.Getenv("USERPROFILE"))
		}
	}
	if home == "" {
		return ""
	}
	return filepath.Clean(filepath.Join(home, ".continue"))
}

func continueSessionsDir() string {
	home := continueHomeDir()
	if home == "" {
		return ""
	}
	return filepath.Join(home, "sessions")
}

func realDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

func isCompressedName(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".zst") || strings.HasSuffix(lower, ".zstd")
}

func isContinueIndexName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	return lower == "sessions.json" || lower == "sessions.json.zst" || lower == "sessions.json.zstd"
}

func isContinueSessionName(name string) bool {
	if isContinueIndexName(name) {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(name))
	return strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, ".json.zst") || strings.HasSuffix(lower, ".json.zstd")
}

func fallbackSessionID(name string) string {
	lower := strings.ToLower(name)
	for _, suffix := range []string{".json.zstd", ".json.zst", ".json"} {
		if strings.HasSuffix(lower, suffix) {
			return strings.TrimSpace(name[:len(name)-len(suffix)])
		}
	}
	return strings.TrimSpace(name)
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	diag := opts.Diagnostics
	root := continueSessionsDir()
	if root == "" {
		return nil, nil
	}
	info, err := os.Lstat(root)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-directory", 1, "Continue sessions directory could not be inspected")
		}
		return nil, nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Continue sessions root refused")
		return nil, nil
	}
	index := readContinueIndex(root, diag)
	entries, err := os.ReadDir(root)
	if err != nil {
		diag.AddCount("unreadable-directory", 1, "Continue sessions directory could not be read")
		return nil, nil
	}
	seen := map[string]bool{}
	var out []contract.Session
	limitHit := false
	for _, entry := range entries {
		if len(out) >= maxSessions {
			limitHit = true
			break
		}
		name := entry.Name()
		if !isContinueSessionName(name) {
			continue
		}
		fp := filepath.Join(root, name)
		fileInfo, err := os.Lstat(fp)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-session", 1, "Continue session file could not be inspected")
			}
			continue
		}
		if fileInfo.Mode()&os.ModeSymlink != 0 || !fileInfo.Mode().IsRegular() {
			diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Continue session file refused")
			continue
		}
		mtimeMS := fileInfo.ModTime().UnixMilli()
		if opts.SinceMillis > 0 && mtimeMS < opts.SinceMillis {
			continue
		}
		data, err := sources.ReadFileBounded(fp, maxSessionBytes)
		if err != nil {
			if isCompressedName(name) {
				diag.AddCount("zstd-decode-failed", 1, "compressed Continue session artifact skipped")
			} else {
				diag.AddCount("unreadable-session", 1, "Continue session unreadable or over size limit")
			}
			continue
		}
		sess := parseContinueSession(data, name, fp, mtimeMS, index, opts.Attribution, diag)
		if sess == nil {
			continue
		}
		if beforeSince(sess, opts.SinceMillis) {
			continue
		}
		key := sess.ExternalSessionID
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, *sess)
	}
	if limitHit {
		diag.AddCount("session-limit-reached", 1, "additional Continue sessions skipped")
	}
	return out, nil
}

// ── sessions.json index ─────────────────────────────────────────────

type continueIndexEntry struct {
	createdMS int64
}

func readContinueIndex(root string, diag *sources.Diagnostics) map[string]continueIndexEntry {
	idx := map[string]continueIndexEntry{}
	var indexPath string
	for _, name := range []string{"sessions.json", "sessions.json.zst", "sessions.json.zstd"} {
		p := filepath.Join(root, name)
		info, err := os.Lstat(p)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			diag.AddCount("unreadable-session", 1, "Continue sessions index could not be inspected")
			return idx
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Continue sessions index refused")
			return idx
		}
		indexPath = p
		break
	}
	if indexPath == "" {
		return idx
	}
	data, err := sources.ReadFileBounded(indexPath, maxIndexBytes)
	if err != nil {
		if isCompressedName(indexPath) {
			diag.AddCount("zstd-decode-failed", 1, "compressed Continue sessions index skipped")
		} else {
			diag.AddCount("unreadable-session", 1, "Continue sessions index unreadable or over size limit")
		}
		return idx
	}
	var raw any
	if err := json.Unmarshal(data, &raw); err != nil {
		diag.AddCount("malformed-index-json", 1, "Continue sessions index JSON is malformed")
		return idx
	}
	rows, ok := raw.([]any)
	if !ok {
		diag.AddCount("malformed-index-json", 1, "Continue sessions index is not a JSON array")
		return idx
	}
	for _, rawRow := range rows {
		row, ok := rawRow.(map[string]any)
		if !ok {
			continue
		}
		sid := strings.TrimSpace(sources.Str(row, "sessionId"))
		if sid == "" {
			continue
		}
		if created, ok := parseTimeValue(row["dateCreated"]); ok && !created.IsZero() {
			idx[sid] = continueIndexEntry{createdMS: created.UnixMilli()}
		}
	}
	return idx
}

// ── session parsing ─────────────────────────────────────────────────

type callActionMeta struct {
	tool   string
	kind   string
	class  string
	callID string
}

type actionBuilder struct {
	sessionID   string
	sourcePath  string
	diag        *sources.Diagnostics
	actions     []contract.ActionEvent
	calls       map[string]callActionMeta
	resultSeen  map[string]bool
	seq         int
	syntheticID int
	toolCalls   int
	limitDiag   bool
}

func newActionBuilder(sessionID, sourcePath string, diag *sources.Diagnostics) *actionBuilder {
	return &actionBuilder{
		sessionID:  sessionID,
		sourcePath: sourcePath,
		diag:       diag,
		calls:      map[string]callActionMeta{},
		resultSeen: map[string]bool{},
	}
}

func (b *actionBuilder) sourceRef() *contract.SourceRef {
	return &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)}
}

func (b *actionBuilder) canEmit() bool {
	if len(b.actions) < maxActions {
		return true
	}
	if !b.limitDiag {
		b.limitDiag = true
		b.diag.AddCount("action-limit-reached", 1, "additional Continue actions skipped")
	}
	return false
}

func parseContinueSession(data []byte, fileName, filePath string, mtimeMS int64, index map[string]continueIndexEntry, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil || doc == nil {
		diag.AddCount("malformed-session-json", 1, "Continue session JSON is malformed")
		return nil
	}
	histRaw, ok := doc["history"]
	if !ok || histRaw == nil {
		diag.AddCount("malformed-session-json", 1, "Continue session history missing")
		return nil
	}
	hist, ok := histRaw.([]any)
	if !ok {
		diag.AddCount("malformed-session-json", 1, "Continue session history is not an array")
		return nil
	}
	if len(hist) == 0 {
		return nil
	}
	extID := strings.TrimSpace(sources.Str(doc, "sessionId"))
	if extID == "" {
		extID = fallbackSessionID(fileName)
	}
	if extID == "" {
		diag.AddCount("malformed-session-header", 1, "Continue session identity missing")
		return nil
	}

	startMS := mtimeMS
	if entry, ok := index[extID]; ok && entry.createdMS > 0 {
		startMS = entry.createdMS
	}
	endMS := mtimeMS
	if endMS <= 0 {
		endMS = startMS
	}
	if startMS <= 0 {
		startMS = endMS
	}
	if startMS <= 0 {
		diag.AddCount("malformed-session-header", 1, "Continue session timestamp missing")
		return nil
	}
	if endMS < startMS {
		endMS = startMS
	}
	startedAt := msToTS(startMS)
	endedAt := msToTS(endMS)
	sessionID := sources.SessionID(slug, extID)
	modelFallback := strings.TrimSpace(sources.Str(doc, "chatModelTitle"))
	b := newActionBuilder(sessionID, filePath, diag)
	prompts := sources.NewPromptScanner()
	var turns []contract.Turn
	sawContent := false
	prevWasCompaction := false
	historyLimitReported := false

	for idx, rawItem := range hist {
		if idx >= maxHistoryItems {
			if !historyLimitReported {
				historyLimitReported = true
				diag.AddCount("history-limit-reached", 1, "additional Continue history items skipped")
			}
			break
		}
		item, ok := rawItem.(map[string]any)
		if !ok {
			diag.AddCount("malformed-history-item", 1, "Continue history item skipped")
			prevWasCompaction = false
			continue
		}
		// Compaction summaries are generated content, not human prompts or
		// actions. Skip them entirely and remember them so Continue's synthetic
		// post-compaction "continue" user turn is not prompt-scanned either.
		if hasKey(item, "conversationSummary") {
			if msg := sources.Sub(item, "message"); msg != nil &&
				strings.ToLower(strings.TrimSpace(sources.Str(msg, "role"))) != "system" {
				sawContent = true
			}
			prevWasCompaction = true
			continue
		}
		msg := sources.Sub(item, "message")
		if msg == nil {
			diag.AddCount("malformed-history-item", 1, "Continue history item missing message")
			prevWasCompaction = false
			continue
		}
		role := strings.ToLower(strings.TrimSpace(sources.Str(msg, "role")))
		if role == "" {
			diag.AddCount("malformed-history-item", 1, "Continue history message role missing")
			prevWasCompaction = false
			continue
		}
		itemTS := endedAt
		switch role {
		case "user":
			text, hasContent := userContent(msg["content"])
			if hasContent {
				sawContent = true
			}
			syntheticContinue := prevWasCompaction && strings.EqualFold(strings.TrimSpace(text), "continue")
			if !syntheticContinue && strings.TrimSpace(text) != "" {
				prompts.ScanText(text)
			}
			prevWasCompaction = false
		case "assistant":
			// Any saved assistant history item is meaningful session content,
			// even though assistant text/reasoning is never emitted or scanned.
			sawContent = true
			calls, itemCalls := collectItemCalls(item, msg)
			for _, spec := range calls {
				b.processCall(spec, itemTS)
			}
			if rawUsage, ok := msg["usage"]; ok {
				if counts, valid := parseContinueUsage(rawUsage); valid {
					if len(turns) >= maxTurns {
						diag.AddCount("turn-limit-reached", 1, "additional Continue usage turns skipped")
					} else {
						modelSlug := modelFromUsage(rawUsage)
						if strings.TrimSpace(modelSlug) == "" {
							modelSlug = modelFallback
						}
						turn := contract.Turn{
							TurnID:           redact.Cap(redact.Text(fmt.Sprintf("%s:assistant:%d", extID, idx)), 200),
							TS:               itemTS,
							ModelProvider:    redact.Cap(redact.Text(continueProvider(modelSlug)), 200),
							ModelSlug:        redact.Cap(redact.Text(strings.TrimSpace(modelSlug)), 200),
							InputTokens:      counts.input,
							OutputTokens:     counts.output,
							CacheReadTokens:  counts.cacheRead,
							CacheWriteTokens: counts.cacheWrite,
						}
						if itemCalls > 0 {
							tc := itemCalls
							turn.ToolCallCount = &tc
						}
						turns = append(turns, turn)
					}
				}
			}
			prevWasCompaction = false
		case "tool":
			sawContent = true
			callID := firstNonEmpty(
				sources.Str(msg, "toolCallId"),
				sources.Str(msg, "tool_call_id"),
				sources.Str(msg, "toolUseId"),
			)
			b.addStandaloneToolResult(strings.TrimSpace(callID), outputText(msg["content"]), itemTS)
			prevWasCompaction = false
		case "thinking":
			// Thinking messages are model-generated reasoning: never scanned or
			// emitted, and never turned into actions.
			sawContent = true
			prevWasCompaction = false
		case "system":
			// System instructions are host/model context: never scanned or emitted.
			prevWasCompaction = false
		default:
			// Unknown/future roles are skipped without scanning or emitting.
			prevWasCompaction = false
		}
	}
	if !sawContent {
		return nil
	}

	if len(turns) == 0 {
		rollup := contract.Turn{}
		if rawUsage, ok := doc["usage"]; ok {
			if counts, valid := parseContinueUsage(rawUsage); valid {
				rollup = contract.Turn{
					TurnID:           "session_rollup",
					TS:               endedAt,
					ModelProvider:    redact.Cap(redact.Text(continueProvider(modelFallback)), 200),
					ModelSlug:        redact.Cap(redact.Text(strings.TrimSpace(modelFallback)), 200),
					InputTokens:      counts.input,
					OutputTokens:     counts.output,
					CacheReadTokens:  counts.cacheRead,
					CacheWriteTokens: counts.cacheWrite,
				}
			}
		}
		if rollup.TurnID == "" {
			rollup = contract.Turn{
				TurnID:        "session_rollup",
				TS:            endedAt,
				ModelProvider: redact.Cap(redact.Text(continueProvider(modelFallback)), 200),
				ModelSlug:     redact.Cap(redact.Text(strings.TrimSpace(modelFallback)), 200),
			}
		}
		if b.toolCalls > 0 {
			tc := b.toolCalls
			rollup.ToolCallCount = &tc
		}
		turns = []contract.Turn{rollup}
	}
	if len(turns) > maxTurns {
		turns = turns[:maxTurns]
	}
	actions := b.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	return &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(extID, 200),
		Attribution:       attr,
		StartedAt:         startedAt,
		EndedAt:           endedAt,
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     prompts.Hits(),
	}
}

// ── user content and prompt gating ─────────────────────────────────

func userContent(content any) (text string, hasContent bool) {
	switch c := content.(type) {
	case string:
		return c, c != ""
	case []any:
		var parts []string
		for _, raw := range c {
			switch part := raw.(type) {
			case string:
				if part != "" {
					parts = append(parts, part)
					hasContent = true
				}
			case map[string]any:
				typ := strings.ToLower(strings.TrimSpace(sources.Str(part, "type")))
				switch typ {
				case "text":
					if t := sources.Str(part, "text"); t != "" {
						parts = append(parts, t)
						hasContent = true
					}
				case "imageurl", "image":
					hasContent = true
				}
			}
		}
		return strings.Join(parts, "\n"), hasContent
	default:
		return "", content != nil
	}
}

// ── tool call and result actions ───────────────────────────────────

type continueCallSpec struct {
	id      string
	name    string
	args    map[string]any
	status  string
	output  string
	mcpHint bool
}

func collectItemCalls(item, msg map[string]any) ([]continueCallSpec, int) {
	states := asMapSlice(item["toolCallStates"])
	msgCalls := asMapSlice(msg["toolCalls"])
	if len(states) == 0 && len(msgCalls) == 0 {
		return nil, 0
	}
	stateSpecs := make([]continueCallSpec, 0, len(states))
	for _, state := range states {
		stateSpecs = append(stateSpecs, parseStateCall(state))
	}
	msgSpecs := make([]continueCallSpec, 0, len(msgCalls))
	for _, mc := range msgCalls {
		msgSpecs = append(msgSpecs, parseMessageCall(mc))
	}
	usedMsgs := make([]bool, len(msgSpecs))
	out := make([]continueCallSpec, 0, len(stateSpecs)+len(msgSpecs))
	for i, spec := range stateSpecs {
		match := -1
		if spec.id != "" {
			for j := range msgSpecs {
				if !usedMsgs[j] && strings.EqualFold(msgSpecs[j].id, spec.id) {
					match = j
					break
				}
			}
		}
		if match < 0 && i < len(msgSpecs) && !usedMsgs[i] &&
			(spec.id == "" || msgSpecs[i].id == "" || strings.EqualFold(spec.id, msgSpecs[i].id)) {
			match = i
		}
		if match >= 0 {
			fillCallSpec(&spec, msgSpecs[match])
			usedMsgs[match] = true
		}
		out = append(out, spec)
	}
	for j, spec := range msgSpecs {
		if usedMsgs[j] {
			continue
		}
		duplicate := false
		if spec.id != "" {
			for _, existing := range out {
				if existing.id != "" && strings.EqualFold(existing.id, spec.id) {
					duplicate = true
					break
				}
			}
		}
		if !duplicate {
			out = append(out, spec)
		}
	}
	count := 0
	for _, spec := range out {
		if strings.TrimSpace(spec.name) != "" {
			count++
		}
	}
	return out, count
}

func fillCallSpec(dst *continueCallSpec, src continueCallSpec) {
	if strings.TrimSpace(dst.id) == "" {
		dst.id = src.id
	}
	if strings.TrimSpace(dst.name) == "" {
		dst.name = src.name
	}
	if len(dst.args) == 0 && len(src.args) > 0 {
		dst.args = src.args
	}
	if !dst.mcpHint {
		dst.mcpHint = src.mcpHint
	}
}

func parseStateCall(state map[string]any) continueCallSpec {
	call := sources.Sub(state, "toolCall")
	if call == nil {
		call = state
	}
	fn := sources.Sub(call, "function")
	spec := continueCallSpec{
		id: firstNonEmpty(
			sources.Str(state, "toolCallId"),
			sources.Str(state, "tool_call_id"),
			sources.Str(call, "id"),
		),
		status: strings.TrimSpace(sources.Str(state, "status")),
		output: outputText(state["output"]),
	}
	if fn != nil {
		spec.name = strings.TrimSpace(sources.Str(fn, "name"))
		if args := asMap(state["parsedArgs"]); len(args) > 0 {
			spec.args = args
		} else {
			spec.args = parseArgs(fn["arguments"])
		}
	} else {
		spec.name = firstNonEmpty(sources.Str(call, "name"), sources.Str(state, "name"))
		if args := asMap(state["parsedArgs"]); len(args) > 0 {
			spec.args = args
		} else {
			spec.args = parseArgs(call["arguments"])
		}
	}
	if spec.name == "" {
		if tool := sources.Sub(state, "tool"); tool != nil {
			if tfn := sources.Sub(tool, "function"); tfn != nil {
				spec.name = strings.TrimSpace(sources.Str(tfn, "name"))
			}
			if spec.name == "" {
				spec.name = strings.TrimSpace(sources.Str(tool, "name"))
			}
		}
	}
	if len(spec.args) == 0 {
		if parsed := asMap(state["parsedArgs"]); len(parsed) > 0 {
			spec.args = parsed
		}
	}
	spec.mcpHint = stateHasMCPMetadata(state)
	return spec
}

func parseMessageCall(mc map[string]any) continueCallSpec {
	fn := sources.Sub(mc, "function")
	name := ""
	var rawArgs any
	if fn != nil {
		name = strings.TrimSpace(sources.Str(fn, "name"))
		rawArgs = fn["arguments"]
	}
	if name == "" {
		name = strings.TrimSpace(sources.Str(mc, "name"))
	}
	if rawArgs == nil {
		rawArgs = mc["arguments"]
	}
	spec := continueCallSpec{
		id:   strings.TrimSpace(sources.Str(mc, "id")),
		name: name,
		args: parseArgs(rawArgs),
	}
	spec.mcpHint = stateHasMCPMetadata(mc) || isMCPName(spec.name)
	return spec
}

func (b *actionBuilder) processCall(spec continueCallSpec, ts string) {
	name := strings.TrimSpace(spec.name)
	if name == "" {
		return
	}
	callID := strings.TrimSpace(spec.id)
	if callID == "" {
		b.syntheticID++
		callID = "continue:call:" + strconv.Itoa(b.syntheticID)
	}
	key := strings.ToLower(callID)
	meta, exists := b.calls[key]
	if !exists {
		b.toolCalls++
		normalized := normalizeContinueToolName(name, spec.mcpHint)
		input := continueToolInput(name, spec.args)
		kind, class, redactedInput, signals := sources.Classify(normalized, input)
		toolName := redact.Cap(redact.Text(name), 200)
		capCallID := redact.Cap(redact.Text(callID), 200)
		meta = callActionMeta{tool: toolName, kind: kind, class: class, callID: capCallID}
		b.calls[key] = meta
		if b.canEmit() {
			action := contract.ActionEvent{
				EventID:     sources.EventID(b.sessionID, "history", b.seq),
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
			if kind == "fetch" {
				action.TargetHost = sources.TargetHost(redactedInput)
			}
			if kind == "read" || kind == "edit" || kind == "write" {
				action.TargetPath = sources.TargetPath(redactedInput)
			}
			b.actions = append(b.actions, action)
			b.seq++
		}
	}
	status := strings.ToLower(strings.TrimSpace(spec.status))
	switch status {
	case "done", "errored", "canceled", "cancelled", "failed", "error":
		b.emitResult(key, meta, status, spec.output, ts)
	}
}

func (b *actionBuilder) emitResult(key string, meta callActionMeta, status, output, ts string) {
	if key == "" || meta.callID == "" {
		return
	}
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
		EventID:    sources.EventID(b.sessionID, "history", b.seq),
		SessionID:  b.sessionID,
		Seq:        b.seq,
		TS:         ts,
		ToolName:   meta.tool,
		Kind:       meta.kind,
		ToolClass:  meta.class,
		EventType:  eventType,
		ToolCallID: meta.callID,
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  b.sourceRef(),
	}
	if exit := continueResultExit(meta.kind, status, output); exit != nil {
		v := *exit
		result.ExitCode = &v
	}
	b.actions = append(b.actions, result)
	b.seq++
}

func (b *actionBuilder) addStandaloneToolResult(callID, output, ts string) {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return
	}
	key := strings.ToLower(callID)
	meta, ok := b.calls[key]
	if !ok {
		// Orphan legacy tool message without a recorded call: skip rather than
		// invent a tool identity.
		return
	}
	status := "done"
	if standaloneToolError(output) {
		status = "errored"
	}
	b.emitResult(key, meta, status, output, ts)
}

func standaloneToolError(text string) bool {
	lower := strings.ToLower(strings.TrimSpace(text))
	if lower == "" {
		return false
	}
	for _, prefix := range []string{
		"error executing tool ",
		"error checking permissions for ",
		"permission denied by user",
		"command blocked by security policy",
		"error: ",
		"error (exit code",
	} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func continueResultExit(kind, status, output string) *int {
	status = strings.ToLower(strings.TrimSpace(status))
	explicit, hasExplicit := lastContinueExitCode(output)
	switch status {
	case "done":
		if kind != "bash" {
			return nil
		}
		if hasExplicit {
			v := explicit
			return &v
		}
		if isContinueBackground(output) || isContinueTimeout(output) {
			return nil
		}
		v := 0
		return &v
	case "errored", "canceled", "cancelled", "failed", "error":
		if kind == "bash" && hasExplicit {
			v := explicit
			return &v
		}
		v := 1
		return &v
	default:
		return nil
	}
}

func lastContinueExitCode(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	matches := continueExitCodeRe.FindAllStringSubmatch(text, -1)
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

func isContinueBackground(text string) bool {
	return strings.Contains(strings.ToLower(text), "command moved to background")
}

func isContinueTimeout(text string) bool {
	lower := strings.ToLower(text)
	return strings.Contains(lower, "command timed out") || strings.Contains(lower, "timed out after")
}

// ── tool normalization and argument inputs ─────────────────────────

func stateHasMCPMetadata(state map[string]any) bool {
	if state == nil {
		return false
	}
	if v, ok := state["mcpUiState"]; ok && v != nil {
		return true
	}
	if tool := sources.Sub(state, "tool"); tool != nil {
		if v, ok := tool["mcpMeta"]; ok && v != nil {
			return true
		}
		if uri := strings.ToLower(strings.TrimSpace(sources.Str(tool, "uri"))); uri != "" && strings.Contains(uri, "mcp") {
			return true
		}
	}
	return false
}

func isMCPName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	return strings.HasPrefix(lower, "mcp__") || strings.HasPrefix(lower, "mcp_") ||
		strings.Contains(lower, "_mcp_") || lower == "mcp"
}

func normalizeContinueToolName(name string, mcpHint bool) string {
	raw := strings.TrimSpace(name)
	lower := strings.ToLower(raw)
	if mcpHint || isMCPName(raw) {
		if strings.HasPrefix(lower, "mcp__") {
			return raw
		}
		return "mcp__" + raw
	}
	switch lower {
	case "bash":
		return "Bash"
	case "read":
		return "Read"
	case "write":
		return "Write"
	case "edit", "multiedit":
		return "Edit"
	case "fetch":
		return "Fetch"
	case "search":
		return "Search"
	case "list":
		return "Glob"
	case "diff":
		return "Read"
	case "subagent":
		return "Subagent"
	case "askquestion":
		return "AskQuestion"
	case "skills":
		return "Skills"
	case "checklist":
		return "Checklist"
	case "checkbackgroundjob":
		return "CheckBackgroundJob"
	case "exit":
		return "Exit"
	case "reportfailure":
		return "ReportFailure"
	case "uploadartifact":
		return "UploadArtifact"
	case "status":
		return "Status"
	default:
		return raw
	}
}

func continueToolInput(rawName string, args map[string]any) string {
	if len(args) == 0 {
		return ""
	}
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := scalarString(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(rawName)) {
	case "bash":
		return get("command", "cmd")
	case "read", "write":
		return get("filepath", "file_path", "path")
	case "edit", "multiedit":
		return get("file_path", "filepath", "path")
	case "fetch":
		return get("url", "uri")
	case "search":
		if s := get("pattern"); s != "" {
			return s
		}
		if s := get("path"); s != "" {
			return s
		}
		return get("file_pattern")
	case "list":
		return get("dirpath", "directory", "path")
	case "askquestion":
		return get("question", "query")
	case "skills":
		return get("skill_name", "name")
	case "diff":
		return get("path")
	case "checklist":
		return get("checklist")
	case "checkbackgroundjob":
		return get("job_id", "id")
	case "reportfailure":
		return get("errorMessage", "error_message", "message")
	case "uploadartifact":
		return get("filePath", "file_path", "path")
	case "subagent":
		return get("description", "subagent_name", "agent")
	case "status":
		return get("status")
	default:
		if s := strings.TrimSpace(sources.PrimaryInput(args)); s != "" {
			return s
		}
		return get(
			"command", "cmd", "file_path", "filepath", "path", "url", "uri",
			"query", "pattern", "question", "description", "name",
		)
	}
}

func scalarString(v any) string {
	switch s := v.(type) {
	case string:
		return strings.TrimSpace(s)
	case []any:
		var parts []string
		for _, item := range s {
			if str, ok := item.(string); ok && strings.TrimSpace(str) != "" {
				parts = append(parts, strings.TrimSpace(str))
			}
		}
		return strings.Join(parts, " ")
	}
	return ""
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func asMapSlice(v any) []map[string]any {
	rows, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(rows))
	for _, raw := range rows {
		if m, ok := raw.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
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

func outputText(v any) string {
	switch o := v.(type) {
	case string:
		return o
	case []any:
		var parts []string
		for _, raw := range o {
			switch item := raw.(type) {
			case string:
				parts = append(parts, item)
			case map[string]any:
				if c, ok := item["content"].(string); ok {
					parts = append(parts, c)
				} else if t, ok := item["text"].(string); ok {
					parts = append(parts, t)
				}
			}
		}
		return strings.Join(parts, "\n")
	case map[string]any:
		if c, ok := o["content"].(string); ok {
			return c
		}
		if t, ok := o["text"].(string); ok {
			return t
		}
	}
	return ""
}

// ── usage ──────────────────────────────────────────────────────────

type continueUsageCounts struct {
	input, output, cacheRead, cacheWrite int64
}

func (u continueUsageCounts) any() bool {
	return u.input > 0 || u.output > 0 || u.cacheRead > 0 || u.cacheWrite > 0
}

// parseContinueUsage reads both Continue's normalized Usage shape
// (promptTokens/completionTokens/promptTokensDetails) and raw openai-adapters
// chunk usage (prompt_tokens/completion_tokens/prompt_tokens_details).
func parseContinueUsage(v any) (continueUsageCounts, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return continueUsageCounts{}, false
	}
	if hasKey(m, "promptTokens") || hasKey(m, "completionTokens") || hasKey(m, "promptTokensDetails") {
		u := continueUsageCounts{
			input:  nonNegValue(m["promptTokens"]),
			output: nonNegValue(m["completionTokens"]),
		}
		if details := sources.Sub(m, "promptTokensDetails"); details != nil {
			u.cacheRead = nonNegValue(details["cachedTokens"])
			u.cacheWrite = nonNegValue(details["cacheWriteTokens"])
		}
		// Continue core and openai-adapters normalize Anthropic cache read/write
		// separately from fresh promptTokens; do not subtract them.
		return u, u.any()
	}
	if !hasKey(m, "prompt_tokens") && !hasKey(m, "completion_tokens") && !hasKey(m, "prompt_tokens_details") {
		return continueUsageCounts{}, false
	}
	rawPrompt := nonNegValue(m["prompt_tokens"])
	u := continueUsageCounts{
		output: nonNegValue(m["completion_tokens"]),
	}
	details := sources.Sub(m, "prompt_tokens_details")
	detailFresh := false
	if details != nil {
		if _, ok := details["cache_read_tokens"]; ok {
			detailFresh = true
		}
		if _, ok := details["cache_write_tokens"]; ok {
			detailFresh = true
		}
		if n, ok := int64Value(details["cache_read_tokens"]); ok && n >= 0 {
			u.cacheRead = n
		} else {
			u.cacheRead = nonNegValue(details["cached_tokens"])
		}
		u.cacheWrite = nonNegValue(details["cache_write_tokens"])
	}
	if detailFresh {
		// openai-adapters Anthropic/Vercel shaped details report cache classes
		// separately from prompt_tokens (which is fresh input).
		u.input = rawPrompt
	} else {
		// Standard OpenAI usage: prompt_tokens includes cached tokens.
		u.input = rawPrompt
		if u.input >= u.cacheRead {
			u.input -= u.cacheRead
		} else {
			u.input = 0
		}
	}
	return u, u.any()
}

func modelFromUsage(v any) string {
	m, ok := v.(map[string]any)
	if !ok {
		return ""
	}
	return strings.TrimSpace(sources.Str(m, "model"))
}

func continueProvider(model string) string {
	lower := strings.ToLower(strings.TrimSpace(model))
	if i := strings.Index(lower, "/"); i > 0 {
		if p := knownProvider(lower[:i]); p != "" {
			return p
		}
		lower = lower[i+1:]
	}
	if p := knownProvider(lower); p != "" {
		return p
	}
	return slug
}

func knownProvider(model string) string {
	lower := strings.ToLower(strings.TrimSpace(model))
	switch {
	case strings.Contains(lower, "claude"):
		return "anthropic"
	case strings.HasPrefix(lower, "gpt"), strings.HasPrefix(lower, "o1"),
		strings.HasPrefix(lower, "o3"), strings.HasPrefix(lower, "o4"),
		strings.Contains(lower, "codex"):
		return "openai"
	case strings.Contains(lower, "gemini"):
		return "google"
	case strings.Contains(lower, "grok"):
		return "xai"
	case strings.Contains(lower, "deepseek"):
		return "deepseek"
	case strings.Contains(lower, "qwen"):
		return "alibaba"
	case strings.Contains(lower, "mistral"), strings.Contains(lower, "codestral"),
		strings.Contains(lower, "devstral"):
		return "mistral"
	case strings.Contains(lower, "llama"):
		return "meta"
	}
	return ""
}

// ── metadata and time helpers ───────────────────────────────────────

func parseTimeValue(v any) (time.Time, bool) {
	switch t := v.(type) {
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return time.Time{}, false
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05"} {
			if parsed, err := time.Parse(layout, s); err == nil {
				return parsed.UTC(), true
			}
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return timeFromEpoch(f)
		}
	case float64:
		return timeFromEpoch(t)
	case int64:
		return timeFromEpoch(float64(t))
	case json.Number:
		if f, err := t.Float64(); err == nil {
			return timeFromEpoch(f)
		}
	}
	return time.Time{}, false
}

func timeFromEpoch(v float64) (time.Time, bool) {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return time.Time{}, false
	}
	if v >= 1e11 {
		return time.UnixMilli(int64(math.Round(v))).UTC(), true
	}
	sec := int64(math.Floor(v))
	ns := int64(math.Round((v - float64(sec)) * 1e9))
	if ns >= 1e9 {
		sec++
		ns -= 1e9
	}
	if ns < 0 {
		ns = 0
	}
	return time.Unix(sec, ns).UTC(), true
}

func msToTS(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
}

func beforeSince(sess *contract.Session, sinceMillis int64) bool {
	if sinceMillis <= 0 || sess == nil {
		return false
	}
	ts := sess.EndedAt
	if ts == "" {
		ts = sess.StartedAt
	}
	if ts == "" {
		return false
	}
	tm, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return false
	}
	return tm.UnixMilli() < sinceMillis
}

func int64Value(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n != math.Trunc(n) || n < math.MinInt64 || n > math.MaxInt64 {
			return 0, false
		}
		return int64(n), true
	case int64:
		return n, true
	case int:
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	case string:
		s := strings.TrimSpace(n)
		if s == "" {
			return 0, false
		}
		if i, err := strconv.ParseInt(s, 10, 64); err == nil {
			return i, true
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return int64Value(f)
		}
	}
	return 0, false
}

func nonNeg(n int64) int64 {
	if n < 0 {
		return 0
	}
	return n
}

func nonNegValue(v any) int64 {
	n, ok := int64Value(v)
	if !ok {
		return 0
	}
	return nonNeg(n)
}

func hasKey(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	_, ok := m[key]
	return ok
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
