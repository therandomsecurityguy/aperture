// Package lmstudio reads LM Studio local conversations from
// ~/.lmstudio/conversations (and older ~/.cache/lm-studio/conversations),
// recursively and bounded, including .json/.json.zst/.json.zstd variants.
// Symlinked/non-regular roots and artifacts are refused with content-free
// diagnostics.
//
// Current conversation documents store messages as
// {versions:[...], currentlySelected:N}; the selected version is audited
// (every regenerated variant stays on disk, but only the selected one is
// active). User singleStep content text blocks are genuine human prompt text
// and are scanned in memory for prompt secrets; file blocks, preprocessed
// context copies, systemPrompt, chat titles, thinking steps, assistant text,
// inline structural/channel markers, and tool blocks/outputs are never
// prompt-scanned or emitted. Legacy flat {role, content} messages remain
// supported.
//
// Assistant multiStep content blocks carry genInfo model/stats metadata.
// Token usage from genInfo.stats (promptTokensCount/predictedTokensCount)
// becomes per-assistant turns with model slug and per-turn tool-call count;
// sessions without per-message usage emit a zero-token session_rollup with
// the total tool-call count. LM Studio persists no per-message timestamps, so
// turns/actions use top-level createdAt/lastMessagedAt bounds with file mtime
// fallback (no durations are invented).
//
// Defensive parsing of plugin/tool content blocks (toolCall/toolResult/
// toolStatus or toolName+params shapes) becomes classified actions with
// native/synthesized call IDs and safe scalar inputs only (commands, paths,
// URLs, queries/patterns/names; file contents, prompts, and tool outputs are
// never emitted). Results pair by call ID with structured exit codes/
// durations or Bash text exit-code fallback, foreground success 0, errors 1,
// and canceled/timeout/interrupted acknowledgements without invented exit
// codes. Malformed JSON/messages/usage/records, compressed/read failures,
// symlink refusals, and parse limits emit diagnostics without content or
// paths.
package lmstudio

import (
	"encoding/json"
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

const slug = "lmstudio"

const (
	maxConversationFiles = 2000
	maxSessions          = 500
	maxConversationBytes = 32 * 1024 * 1024
	maxMessages          = 20000
	maxActions           = 5000
	maxTurns             = 2000
	maxDepth             = 5
	maxDurationMS        = 31_536_000_000
	maxExitCodeMatches   = 64
)

var lmExitCodeRe = regexp.MustCompile(`(?i)(?:exit code|exit status|exited with (?:exit )?(?:code|status)|command exited with (?:exit )?(?:code|status))\s*[:=]?\s*(-?\d+)`)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, dir := range paths.ResolveAll("lmstudio.conversations") {
		info, err := os.Lstat(dir)
		if err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			return true
		}
	}
	return false
}

func isCompressedName(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".zst") || strings.HasSuffix(lower, ".zstd")
}

func isConversationName(name string) bool {
	if strings.HasPrefix(name, ".") {
		return false
	}
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, ".json.zst") || strings.HasSuffix(lower, ".json.zstd")
}

func conversationStem(name string) string {
	base := filepath.Base(name)
	lower := strings.ToLower(base)
	for _, suffix := range []string{".zstd", ".zst"} {
		if strings.HasSuffix(lower, suffix) {
			base = base[:len(base)-len(suffix)]
			lower = lower[:len(lower)-len(suffix)]
			break
		}
	}
	for _, suffix := range []string{".conversation.json", ".json"} {
		if strings.HasSuffix(lower, suffix) {
			base = base[:len(base)-len(suffix)]
			break
		}
	}
	return strings.TrimSpace(base)
}

func listConversationFiles(root string, diag *sources.Diagnostics) []string {
	var out []string
	limitReported := false
	reportLimit := func() {
		if limitReported {
			return
		}
		limitReported = true
		diag.AddCount("parse-limit-reached", 1, "additional LM Studio conversation files skipped")
	}
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if depth > maxDepth || len(out) >= maxConversationFiles {
			if len(out) >= maxConversationFiles {
				reportLimit()
			}
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "LM Studio conversations directory could not be read")
			return
		}
		for _, entry := range entries {
			if len(out) >= maxConversationFiles {
				reportLimit()
				return
			}
			name := entry.Name()
			path := filepath.Join(dir, name)
			info, err := os.Lstat(path)
			if err != nil {
				diag.AddCount("unreadable-file", 1, "LM Studio conversation entry could not be inspected")
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-lmstudio-artifact", 1, "symlinked LM Studio artifact refused")
				continue
			}
			if info.IsDir() {
				walk(path, depth+1)
				continue
			}
			if !info.Mode().IsRegular() || !isConversationName(name) {
				continue
			}
			out = append(out, path)
		}
	}
	walk(root, 1)
	sort.Strings(out)
	return out
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	diag := opts.Diagnostics
	var out []contract.Session
	seenRoots := map[string]bool{}
	seenSessions := map[string]bool{}
	filesSeen := 0
	limitReported := false
	reportLimit := func(msg string) {
		if limitReported {
			return
		}
		limitReported = true
		diag.AddCount("parse-limit-reached", 1, msg)
	}
	for _, root := range paths.ResolveAll("lmstudio.conversations") {
		if seenRoots[root] {
			continue
		}
		seenRoots[root] = true
		info, err := os.Lstat(root)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "LM Studio conversations root could not be inspected")
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-lmstudio-artifact", 1, "symlinked or non-regular LM Studio conversations root refused")
			continue
		}
		for _, fp := range listConversationFiles(root, diag) {
			if filesSeen >= maxConversationFiles {
				reportLimit("additional LM Studio conversation files skipped")
				return out, nil
			}
			filesSeen++
			sess := parseConversationFile(fp, opts, diag)
			if sess == nil {
				continue
			}
			if beforeSince(sess, opts.SinceMillis) {
				continue
			}
			if seenSessions[sess.SessionID] {
				continue
			}
			seenSessions[sess.SessionID] = true
			out = append(out, *sess)
			if len(out) >= maxSessions {
				reportLimit("additional LM Studio sessions skipped")
				return out, nil
			}
		}
	}
	return out, nil
}

// ── conversation parsing ────────────────────────────────────────────

type lmUsage struct {
	input      int64
	output     int64
	cacheRead  int64
	cacheWrite int64
}

func (u lmUsage) any() bool {
	return u.input > 0 || u.output > 0 || u.cacheRead > 0 || u.cacheWrite > 0
}

type conversationParser struct {
	sessionID     string
	extID         string
	sourcePath    string
	diag          *sources.Diagnostics
	prompts       *sources.PromptScanner
	builder       *actionBuilder
	turns         []contract.Turn
	turnLimit     bool
	fallbackModel string
	endTS         string
	sawMessage    bool
}

func parseConversationFile(path string, opts sources.ScanOpts, diag *sources.Diagnostics) *contract.Session {
	info, err := os.Lstat(path)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "LM Studio conversation could not be inspected")
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-lmstudio-artifact", 1, "symlinked or non-regular LM Studio conversation refused")
		return nil
	}
	mtimeMS := info.ModTime().UnixMilli()
	data, err := sources.ReadFileBounded(path, maxConversationBytes)
	if err != nil {
		if isCompressedName(path) {
			diag.AddCount("zstd-decode-failed", 1, "compressed LM Studio conversation skipped")
		} else {
			diag.AddCount("unreadable-file", 1, "LM Studio conversation unreadable or oversized")
		}
		return nil
	}
	var raw any
	if err := json.Unmarshal(data, &raw); err != nil || raw == nil {
		diag.AddCount("malformed-conversation-json", 1, "LM Studio conversation JSON skipped")
		return nil
	}
	doc, ok := raw.(map[string]any)
	if !ok {
		diag.AddCount("malformed-conversation-json", 1, "LM Studio conversation shape skipped")
		return nil
	}
	msgRaw, hasMessages := doc["messages"]
	if !hasMessages || msgRaw == nil {
		return nil
	}
	messages, ok := msgRaw.([]any)
	if !ok {
		diag.AddCount("malformed-conversation-json", 1, "LM Studio messages field skipped")
		return nil
	}
	if len(messages) == 0 {
		return nil
	}
	extID := firstNonEmpty(manifestString(doc, "id"), conversationStem(path))
	if extID == "" {
		extID = conversationStem(path)
	}
	createdAt := nonNegInt(doc["createdAt"])
	userLast := nonNegInt(doc["userLastMessagedAt"])
	assistantLast := nonNegInt(doc["assistantLastMessagedAt"])
	startMS := createdAt
	if startMS == 0 {
		startMS = mtimeMS
	}
	endMS := maxInt64(createdAt, userLast, assistantLast)
	if endMS == 0 {
		endMS = mtimeMS
	}
	if endMS < startMS {
		endMS = startMS
	}
	startedTS := msToTS(startMS)
	endedTS := msToTS(endMS)
	fallbackModel := ""
	if m := sources.Sub(doc, "lastUsedModel"); m != nil {
		fallbackModel = firstNonEmpty(manifestString(m, "indexedModelIdentifier"), manifestString(m, "identifier"))
	}
	fallbackModel = firstNonEmpty(fallbackModel, manifestString(doc, "model"))
	sessionID := sources.SessionID(slug, extID)
	prompts := sources.NewPromptScanner()
	attr := opts.Attribution
	attr.ToolSlug = slug
	attr.AgentID = slug + ":default"
	p := &conversationParser{
		sessionID: sessionID, extID: extID, sourcePath: path, diag: diag, prompts: prompts,
		builder:       newActionBuilder(sessionID, path, diag),
		fallbackModel: fallbackModel, endTS: endedTS,
	}
	msgLimitReported := false
	for idx, rawMsg := range messages {
		if idx >= maxMessages {
			if !msgLimitReported {
				msgLimitReported = true
				diag.AddCount("parse-limit-reached", 1, "additional LM Studio messages skipped")
			}
			break
		}
		msg, ok := rawMsg.(map[string]any)
		if !ok {
			diag.AddCount("malformed-lmstudio-message", 1, "LM Studio message skipped")
			continue
		}
		p.processMessage(msg, idx)
	}
	if !p.sawMessage {
		return nil
	}
	turns := p.turns
	if len(turns) == 0 {
		rollup := contract.Turn{
			TurnID:        "session_rollup",
			TS:            endedTS,
			ModelProvider: "lmstudio",
			ModelSlug:     redact.Cap(redact.Text(fallbackModel), 200),
		}
		if p.builder.toolCalls > 0 {
			tc := p.builder.toolCalls
			rollup.ToolCallCount = &tc
		}
		turns = []contract.Turn{rollup}
	}
	if len(turns) > maxTurns {
		turns = turns[:maxTurns]
	}
	actions := p.builder.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	return &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(extID, 200),
		Attribution:       attr,
		StartedAt:         startedTS,
		EndedAt:           endedTS,
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     prompts.Hits(),
		Tags:              []string{"local-model"},
	}
}

func (p *conversationParser) processMessage(msg map[string]any, idx int) {
	selected := selectedVersion(msg)
	role := strings.ToLower(strings.TrimSpace(firstNonEmpty(
		manifestString(msg, "roleOverride"),
		manifestString(selected, "role"),
		manifestString(msg, "role"),
	)))
	if role == "" {
		return
	}
	p.sawMessage = true
	callsInMessage := 0
	switch role {
	case "user":
		p.scanUserContent(selected, msg)
		callsInMessage += p.processToolBlocks(selected, msg)
	case "assistant":
		usage, model, okUsage := p.assistantUsage(selected, msg)
		if model == "" {
			model = p.fallbackModel
		}
		callsInMessage += p.processAssistantContent(selected, msg)
		if okUsage && usage.any() {
			if len(p.turns) >= maxTurns {
				if !p.turnLimit {
					p.turnLimit = true
					p.diag.AddCount("parse-limit-reached", 1, "additional LM Studio usage turns skipped")
				}
			} else {
				turn := contract.Turn{
					TurnID:           redact.Cap(p.extID+":assistant:"+strconv.Itoa(idx), 200),
					TS:               p.endTS,
					ModelProvider:    "lmstudio",
					ModelSlug:        redact.Cap(redact.Text(model), 200),
					InputTokens:      usage.input,
					OutputTokens:     usage.output,
					CacheReadTokens:  usage.cacheRead,
					CacheWriteTokens: usage.cacheWrite,
				}
				if callsInMessage > 0 {
					tc := callsInMessage
					turn.ToolCallCount = &tc
				}
				p.turns = append(p.turns, turn)
			}
		}
	default:
		// Non-user/assistant roles never prompt-scan; still pair tool blocks
		// if a plugin persisted them on a tool/system-shaped message.
		callsInMessage += p.processToolBlocks(selected, msg)
		_ = callsInMessage
	}
}

func selectedVersion(msg map[string]any) map[string]any {
	if rawVersions, ok := msg["versions"].([]any); ok && len(rawVersions) > 0 {
		idx := 0
		if n, ok := nonNegIntOK(msg["currentlySelected"]); ok && int(n) < len(rawVersions) {
			idx = int(n)
		}
		if v, ok := rawVersions[idx].(map[string]any); ok {
			return v
		}
	}
	return msg
}

func (p *conversationParser) scanUserContent(selected, rawMsg map[string]any) {
	content := selected["content"]
	if content == nil {
		content = rawMsg["content"]
	}
	switch c := content.(type) {
	case string:
		if strings.TrimSpace(c) != "" {
			p.prompts.ScanText(c)
		}
	case []any:
		for _, raw := range c {
			block, ok := raw.(map[string]any)
			if !ok {
				if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" {
					p.prompts.ScanText(s)
				}
				continue
			}
			typ := strings.ToLower(strings.TrimSpace(sources.Str(block, "type")))
			if typ == "text" || typ == "" {
				if text, ok := block["text"].(string); ok && strings.TrimSpace(text) != "" {
					p.prompts.ScanText(text)
				}
			}
			// file blocks, images, and preprocessed copies are excluded.
		}
	}
}

func (p *conversationParser) assistantUsage(selected, rawMsg map[string]any) (lmUsage, string, bool) {
	var usage lmUsage
	var model string
	ok := false
	if steps, stepsOK := selected["steps"].([]any); stepsOK {
		for _, rawStep := range steps {
			step, okStep := rawStep.(map[string]any)
			if !okStep {
				continue
			}
			if gen := sources.Sub(step, "genInfo"); gen != nil {
				if u, m, valid := parseGenInfo(gen, p.diag); valid {
					if u.any() || !ok {
						usage = u
						ok = true
					}
					model = firstNonEmpty(m, model)
				}
			}
		}
	}
	if !ok {
		if legacy := sources.Sub(selected, "usage"); legacy != nil {
			u, valid := parseLegacyUsage(legacy, p.diag)
			if valid {
				usage = u
				ok = true
			}
		} else if stats := sources.Sub(selected, "stats"); stats != nil {
			u, valid := parseStatsMap(stats, p.diag)
			if valid {
				usage = u
				ok = true
			}
		} else if legacy := sources.Sub(rawMsg, "usage"); legacy != nil {
			u, valid := parseLegacyUsage(legacy, p.diag)
			if valid {
				usage = u
				ok = true
			}
		}
	}
	if model == "" {
		if sender := sources.Sub(selected, "senderInfo"); sender != nil {
			model = manifestString(sender, "senderName")
		}
	}
	if model == "" {
		model = firstNonEmpty(manifestString(selected, "model"), manifestString(rawMsg, "model"))
	}
	return usage, model, ok
}

func parseGenInfo(gen map[string]any, diag *sources.Diagnostics) (lmUsage, string, bool) {
	model := firstNonEmpty(manifestString(gen, "indexedModelIdentifier"), manifestString(gen, "identifier"), manifestString(gen, "model"))
	stats := sources.Sub(gen, "stats")
	if stats == nil {
		return lmUsage{}, model, false
	}
	usage, ok := parseStatsMap(stats, diag)
	return usage, model, ok
}

func parseStatsMap(stats map[string]any, diag *sources.Diagnostics) (lmUsage, bool) {
	u := lmUsage{}
	valid := false
	read := func(keys ...string) (int64, bool) {
		for _, key := range keys {
			raw, exists := stats[key]
			if !exists || raw == nil {
				continue
			}
			n, ok := int64Value(raw)
			if !ok || n < 0 {
				diag.AddCount("malformed-lmstudio-usage", 1, "LM Studio usage token field skipped")
				return 0, false
			}
			return n, true
		}
		return 0, false
	}
	if n, ok := read("promptTokensCount", "promptTokens", "input_tokens", "inputTokens"); ok {
		u.input = n
		valid = true
	}
	if n, ok := read("predictedTokensCount", "predictedTokens", "output_tokens", "outputTokens"); ok {
		u.output = n
		valid = true
	}
	if n, ok := read("cacheReadTokens", "cache_read_input_tokens", "cacheReads"); ok {
		u.cacheRead = n
		valid = true
	}
	if n, ok := read("cacheWriteTokens", "cache_creation_input_tokens", "cacheWrites"); ok {
		u.cacheWrite = n
		valid = true
	}
	return u, valid
}

func parseLegacyUsage(m map[string]any, diag *sources.Diagnostics) (lmUsage, bool) {
	return parseStatsMap(m, diag)
}

func (p *conversationParser) processAssistantContent(selected, rawMsg map[string]any) int {
	_ = rawMsg
	calls := 0
	if steps, ok := selected["steps"].([]any); ok && len(steps) > 0 {
		for _, rawStep := range steps {
			step, ok := rawStep.(map[string]any)
			if !ok {
				continue
			}
			typ := strings.ToLower(strings.TrimSpace(sources.Str(step, "type")))
			if typ == "debuginfoblock" || typ == "debug_info_block" {
				continue
			}
			if typ == "toolstatus" || typ == "tool_status" {
				p.handleToolBlock(step)
				continue
			}
			if style := sources.Sub(step, "style"); style != nil {
				if strings.EqualFold(strings.TrimSpace(sources.Str(style, "type")), "thinking") {
					continue
				}
			}
			if typ != "" && typ != "contentblock" && typ != "content_block" {
				continue
			}
			calls += p.processContentBlocks(step["content"])
		}
		return calls
	}
	if content, exists := selected["content"]; exists && content != nil {
		calls += p.processContentBlocks(content)
	}
	return calls
}

func (p *conversationParser) processToolBlocks(selected, rawMsg map[string]any) int {
	_ = rawMsg
	calls := 0
	if steps, ok := selected["steps"].([]any); ok {
		for _, rawStep := range steps {
			step, ok := rawStep.(map[string]any)
			if !ok {
				continue
			}
			typ := strings.ToLower(strings.TrimSpace(sources.Str(step, "type")))
			if typ == "toolstatus" || typ == "tool_status" {
				p.handleToolBlock(step)
				continue
			}
			if typ != "" && typ != "contentblock" && typ != "content_block" {
				continue
			}
			if style := sources.Sub(step, "style"); style != nil {
				if strings.EqualFold(strings.TrimSpace(sources.Str(style, "type")), "thinking") {
					continue
				}
			}
			calls += p.processToolBlocksInContent(step["content"])
		}
	}
	if content, exists := selected["content"]; exists && content != nil {
		calls += p.processToolBlocksInContent(content)
	}
	return calls
}

func (p *conversationParser) processContentBlocks(content any) int {
	calls := 0
	arr, ok := content.([]any)
	if !ok {
		return 0
	}
	for _, raw := range arr {
		block, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if p.handleToolBlock(block) {
			calls++
		}
	}
	return calls
}

func (p *conversationParser) processToolBlocksInContent(content any) int {
	return p.processContentBlocks(content)
}

// handleToolBlock recognizes defensive plugin/tool content blocks and returns
// true when a call block was handled.
func (p *conversationParser) handleToolBlock(block map[string]any) bool {
	typ := strings.ToLower(strings.TrimSpace(sources.Str(block, "type")))
	toolName := firstNonEmpty(
		manifestString(block, "toolName"),
		manifestString(block, "tool_name"),
		manifestString(block, "name"),
		manifestString(block, "tool"),
	)
	callID := firstNonEmpty(
		scalarString(block["callId"]),
		scalarString(block["call_id"]),
		scalarString(block["id"]),
	)
	argsRaw, hasArgs := firstPresent(block, "params", "parameters", "arguments", "input", "args")
	resultRaw, hasResult := firstPresent(block, "result", "output")
	status := blockStatus(block)
	isResultType := typ == "toolresult" || typ == "tool_result" || typ == "tooloutput" ||
		typ == "tool_output" || typ == "toolstatus" || typ == "tool_status"
	isCallType := typ == "toolcall" || typ == "tool_call" || typ == "tooluse" ||
		typ == "tool_use" || typ == "functioncall" || typ == "function_call" || typ == "mcptoolcall"
	if !isResultType && !isCallType {
		switch {
		case toolName != "" && hasArgs && !hasResult:
			isCallType = true
		case callID != "" && (hasResult || status != ""):
			isResultType = true
		case strings.Contains(typ, "tool") && toolName != "":
			isCallType = true
		default:
			return false
		}
	}
	if isResultType && !isCallType {
		p.processToolResultBlock(block, callID, resultRaw, status)
		return false
	}
	if toolName == "" {
		return false
	}
	args := parseArgsMap(argsRaw)
	background := isBackgroundCall(toolName, args)
	p.builder.addCall(callID, toolName, args, p.endTS, background)
	return true
}

func (p *conversationParser) processToolResultBlock(block map[string]any, callID string, resultRaw any, status string) {
	if callID == "" {
		callID = firstNonEmpty(scalarString(block["callId"]), scalarString(block["call_id"]))
	}
	if callID == "" {
		p.diag.AddCount("malformed-lmstudio-message", 1, "LM Studio tool result without call id skipped")
		return
	}
	spec := resultSpec{
		callID:  callID,
		content: flattenToolResult(resultRaw),
		status:  status,
		isError: status == "error" || status == "failed" || status == "failure" ||
			status == "denied" || status == "rejected" || status == "canceled" || status == "cancelled",
		ts: p.endTS,
	}
	if resultMap, ok := resultRaw.(map[string]any); ok {
		if code, ok := intField(resultMap, "exitCode", "exit_code", "code"); ok && code >= math.MinInt32 && code <= math.MaxInt32 {
			v := int(code)
			spec.explicitExit = &v
		}
		if duration, ok := intField(resultMap, "durationMs", "duration_ms", "totalDurationMs", "elapsedMs"); ok && duration > 0 && duration <= maxDurationMS {
			v := duration
			spec.explicitDuration = &v
		}
	}
	if code, ok := intField(block, "exitCode", "exit_code", "code"); ok && code >= math.MinInt32 && code <= math.MaxInt32 {
		v := int(code)
		spec.explicitExit = &v
	}
	if duration, ok := intField(block, "durationMs", "duration_ms", "totalDurationMs", "elapsedMs"); ok && duration > 0 && duration <= maxDurationMS {
		v := duration
		spec.explicitDuration = &v
	}
	p.builder.addResult(spec)
}

func blockStatus(block map[string]any) string {
	if status, ok := block["status"].(string); ok {
		return strings.ToLower(strings.TrimSpace(status))
	}
	if statusMap, ok := block["status"].(map[string]any); ok {
		if typ := manifestString(statusMap, "type"); typ != "" {
			return strings.ToLower(typ)
		}
	}
	if ss := sources.Sub(block, "statusState"); ss != nil {
		if rawStatus, ok := ss["status"]; ok {
			switch st := rawStatus.(type) {
			case string:
				return strings.ToLower(strings.TrimSpace(st))
			case map[string]any:
				if typ := manifestString(st, "type"); typ != "" {
					return strings.ToLower(typ)
				}
			}
		}
		if st := manifestString(ss, "status"); st != "" {
			return strings.ToLower(st)
		}
	}
	return ""
}

func flattenToolResult(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []any:
		var parts []string
		for _, raw := range x {
			if s := flattenToolResult(raw); strings.TrimSpace(s) != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, "\n")
	case map[string]any:
		for _, key := range []string{"text", "content", "output", "stdout", "stderr", "result", "message"} {
			if raw, ok := x[key]; ok {
				if s := flattenToolResult(raw); strings.TrimSpace(s) != "" {
					return s
				}
			}
		}
	}
	return ""
}

func parseArgsMap(v any) map[string]any {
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

// ── action builder ──────────────────────────────────────────────────

type callMeta struct {
	tool        string
	kind        string
	class       string
	callID      string
	background  bool
	actionIndex int
}

type resultSpec struct {
	callID           string
	isError          bool
	content          string
	explicitExit     *int
	explicitDuration *int64
	status           string
	ts               string
}

type actionBuilder struct {
	sessionID   string
	sourcePath  string
	diag        *sources.Diagnostics
	actions     []contract.ActionEvent
	calls       map[string]callMeta
	pending     map[string]resultSpec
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
		calls:      map[string]callMeta{},
		pending:    map[string]resultSpec{},
		resultSeen: map[string]bool{},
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
		b.diag.AddCount("parse-limit-reached", 1, "additional LM Studio actions skipped")
	}
	return false
}

func (b *actionBuilder) addCall(id, name string, args map[string]any, ts string, background bool) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	callID := strings.TrimSpace(id)
	if callID == "" {
		b.syntheticID++
		callID = "lmstudio:call:" + strconv.Itoa(b.syntheticID)
	}
	key := strings.ToLower(callID)
	normalized := normalizeToolName(name)
	input := toolInput(name, args)
	kind, class, redactedInput, signals := sources.Classify(normalized, input)
	toolName := redact.Cap(redact.Text(name), 200)
	capCallID := redact.Cap(redact.Text(callID), 200)
	if existing, ok := b.calls[key]; ok {
		existing.tool = toolName
		existing.kind = kind
		existing.class = class
		existing.background = background
		if existing.actionIndex >= 0 && existing.actionIndex < len(b.actions) {
			a := &b.actions[existing.actionIndex]
			a.ToolName = toolName
			a.Kind = kind
			a.ToolClass = class
			a.Input = redactedInput
			a.RiskSignals = signals
			a.EventType = contract.DefaultEventType(kind)
			a.TargetHost = ""
			a.TargetPath = ""
			if kind == "fetch" {
				a.TargetHost = sources.TargetHost(redactedInput)
			}
			if kind == "read" || kind == "edit" || kind == "write" {
				a.TargetPath = sources.TargetPath(redactedInput)
			}
		}
		b.calls[key] = existing
		return
	}
	b.toolCalls++
	meta := callMeta{tool: toolName, kind: kind, class: class, callID: capCallID, background: background, actionIndex: -1}
	b.calls[key] = meta
	if b.canEmit() {
		action := contract.ActionEvent{
			EventID:     sources.EventID(b.sessionID, "lmstudio", b.seq),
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
		meta.actionIndex = len(b.actions)
		b.calls[key] = meta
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
	if !b.canEmit() {
		return
	}
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	result := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "lmstudio", b.seq),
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
	if exit := resultExit(meta, spec); exit != nil {
		v := *exit
		result.ExitCode = &v
	}
	if spec.explicitDuration != nil {
		v := *spec.explicitDuration
		result.DurationMS = &v
	}
	b.actions = append(b.actions, result)
	b.seq++
}

func resultExit(meta callMeta, spec resultSpec) *int {
	statusError := spec.status == "error" || spec.status == "failed" || spec.status == "failure" ||
		spec.status == "denied" || spec.status == "rejected" || spec.status == "canceled" || spec.status == "cancelled"
	if meta.kind == "bash" {
		if spec.explicitExit != nil {
			v := *spec.explicitExit
			return &v
		}
		if code, ok := lastExitCode(spec.content); ok {
			v := code
			return &v
		}
		if meta.background || noExitStatus(spec.status) || noExitAcknowledgement(strings.ToLower(spec.content)) {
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

func noExitStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "running", "background", "backgrounded", "async", "pending",
		"timeout", "timed_out", "timedout", "canceled", "cancelled",
		"interrupted", "signal":
		return true
	}
	return false
}

func lastExitCode(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	matches := lmExitCodeRe.FindAllStringSubmatch(text, maxExitCodeMatches)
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

func noExitAcknowledgement(lower string) bool {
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
		"canceled",
		"cancelled",
		"killed",
		"exit code: <undefined",
		"exit code is undefined",
		"exit status: unknown",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func normalizeToolName(name string) string {
	raw := strings.TrimSpace(name)
	lower := strings.ToLower(raw)
	switch {
	case strings.Contains(lower, "bash") || strings.Contains(lower, "shell") ||
		strings.Contains(lower, "terminal") || strings.Contains(lower, "command") ||
		strings.Contains(lower, "exec") || lower == "run":
		return "Bash"
	case strings.Contains(lower, "edit") || strings.Contains(lower, "patch") || strings.Contains(lower, "replace"):
		return "Edit"
	case strings.Contains(lower, "write") || strings.Contains(lower, "create"):
		return "Write"
	case strings.Contains(lower, "read") || strings.Contains(lower, "view") || strings.Contains(lower, "cat"):
		return "Read"
	case strings.Contains(lower, "search") || strings.Contains(lower, "grep") ||
		strings.Contains(lower, "find") || strings.Contains(lower, "glob"):
		return "Search"
	case strings.Contains(lower, "fetch") || strings.Contains(lower, "http") ||
		strings.Contains(lower, "web") || strings.Contains(lower, "browser"):
		return "FetchURL"
	default:
		return raw
	}
}

var safeToolKeys = []string{
	"command", "cmd", "path", "file_path", "filePath", "url", "uri", "query",
	"pattern", "regex", "glob", "name", "id", "mode", "description", "server",
	"tool", "tool_name", "artifact_id", "shell_id", "session_id", "language",
}

func toolInput(rawName string, args map[string]any) string {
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
	lower := strings.ToLower(strings.TrimSpace(rawName))
	switch {
	case strings.Contains(lower, "bash") || strings.Contains(lower, "shell") ||
		strings.Contains(lower, "terminal") || strings.Contains(lower, "command") ||
		strings.Contains(lower, "exec") || lower == "run":
		return get("command", "cmd")
	case strings.Contains(lower, "read") || strings.Contains(lower, "write") ||
		strings.Contains(lower, "edit") || strings.Contains(lower, "patch") ||
		strings.Contains(lower, "replace") || strings.Contains(lower, "create"):
		return get("path", "file_path", "filePath")
	case strings.Contains(lower, "search") || strings.Contains(lower, "grep") ||
		strings.Contains(lower, "glob") || strings.Contains(lower, "find"):
		return get("pattern", "regex", "query", "glob", "path")
	case strings.Contains(lower, "fetch") || strings.Contains(lower, "web") || strings.Contains(lower, "http"):
		return get("url", "uri", "query")
	}
	for _, key := range safeToolKeys {
		if s := scalarString(args[key]); s != "" {
			return s
		}
	}
	return ""
}

func isBackgroundCall(name string, args map[string]any) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if !strings.Contains(lower, "bash") && !strings.Contains(lower, "shell") &&
		!strings.Contains(lower, "terminal") && !strings.Contains(lower, "command") &&
		!strings.Contains(lower, "exec") && lower != "run" {
		return false
	}
	for _, key := range []string{"run_in_background", "runInBackground", "background"} {
		if b, ok := args[key].(bool); ok && b {
			return true
		}
	}
	return false
}

// ── helpers ─────────────────────────────────────────────────────────

func manifestString(m map[string]any, key string) string {
	if v, ok := m[key].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func scalarString(v any) string {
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

func int64Value(v any) (int64, bool) {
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

func nonNegInt(v any) int64 {
	n, ok := nonNegIntOK(v)
	if !ok {
		return 0
	}
	return n
}

func nonNegIntOK(v any) (int64, bool) {
	n, ok := int64Value(v)
	if !ok || n < 0 {
		return 0, false
	}
	return n, true
}

func intField(m map[string]any, keys ...string) (int64, bool) {
	for _, key := range keys {
		if raw, ok := m[key]; ok && raw != nil {
			if n, ok := int64Value(raw); ok {
				return n, true
			}
		}
	}
	return 0, false
}

func firstPresent(m map[string]any, keys ...string) (any, bool) {
	for _, key := range keys {
		if raw, ok := m[key]; ok && raw != nil {
			return raw, true
		}
	}
	return nil, false
}

func maxInt64(values ...int64) int64 {
	var max int64
	for _, v := range values {
		if v > max {
			max = v
		}
	}
	return max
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
