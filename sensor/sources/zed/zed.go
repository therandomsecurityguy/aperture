// Package zed reads Zed agent-panel threads from threads.db. The data
// BLOB is the thread document as zstd-compressed JSON (data_type='zstd';
// older rows are plain 'json').
//
// The database row supplies id, updated_at, optional created_at/parent_id, and
// the versioned thread JSON. Current threads (DbThread 0.3.0 / SharedThread
// 1.0.0) persist Message::User / Message::Agent / Message::Resume /
// Message::Compaction entries with UserMessageContent (text, mention, image)
// and AgentMessageContent (text, thinking, redacted thinking, tool use) plus
// tool_results. Legacy 0.2.0/0.1.0 and pre-version thread JSON are read
// best-effort for their segments/text/tool_uses/tool_results shapes.
// Request token usage is stored either as a user-message-id map or a legacy
// per-message array; cumulative_token_usage includes the rest — a remainder
// turn tops up to the exact cumulative total (never double-counts). Zed's
// TokenUsage input_tokens is fresh input excluding cache read/creation, so
// cache counters are preserved separately without subtraction.
//
// Prompt-secret scanning is limited to genuine human user text in root
// sessions (no parent_id/subagent_context parent/depth): only current
// UserMessageContent::Text parts and legacy non-hidden user text/segments are
// scanned. Mentions (attached files, symbols, rules, threads, diffs, URLs,
// skills, etc.), images, compaction summaries/provider-native compaction
// items, Resume markers, system/thinking/assistant text, tool argument
// contents (write content, edit hunks, agent/thread prompts), tool results,
// draft prompts, project snapshots, detailed summaries, sandbox grants, and
// raw JSON/DB payloads are never prompt-scanned or emitted as prompt text.
// Subagent child threads carry SubAgentId/ParentSessionId and their prompts
// are never scanned.
//
// Tool uses become classified actions with native call IDs; results pair by
// tool_use_id and are deduplicated. Built-in inputs are reduced to scalar
// command/path/query/url/pattern/label/title/question inputs (never file
// contents, edit hunks, or subagent prompts). Terminal output supplies
// exit-code fallback from "failed with exit code N" text and structured
// exit_code fields; foreground success emits exit 0, errored results emit
// exit 1, and timeout/user-stopped/unexpected-termination acknowledgements
// invent no exit code. There are no per-message timestamps or tool durations,
// so turns/actions use the row updated_at fallback and no durations are
// invented. Sessions without usage emit a zero-token session_rollup with
// model/tool-call metadata. Symlinked/non-regular SQLite artifacts are refused
// by sqlitesafe; malformed JSON/messages/usage/timestamps and decode failures
// emit content-free diagnostics.
package zed

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
	"github.com/aperture-security/aperture/sensor/sqlitesafe"
)

const slug = "zed"

const (
	maxThreads           = 2000
	maxThreadBytes       = 64 * 1024 * 1024
	maxMessagesPerThread = 20_000
	maxTurns             = 2000
	maxActions           = 5000
)

var zedExitCodeRe = regexp.MustCompile(`(?i)(?:failed with exit code|command failed with exit code|exited with code|exit code:?)\s+(-?\d+)`)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool { return len(paths.ResolveAll("zed.threads")) > 0 }

func tableColumns(db *sql.DB, table string) (map[string]bool, error) {
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols := map[string]bool{}
	for rows.Next() {
		var cid, notNull, pk int
		var name, ctype string
		var dflt any
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk); err != nil {
			return nil, err
		}
		cols[strings.ToLower(name)] = true
	}
	return cols, rows.Err()
}

func sqlCol(cols map[string]bool, name string) string {
	if cols[strings.ToLower(name)] {
		return name
	}
	return "NULL"
}

var zstdDecoder *zstd.Decoder

func init() {
	zstdDecoder, _ = zstd.NewReader(nil, zstd.WithDecoderMaxMemory(64<<20))
}

func decode(data []byte, dataType string) ([]byte, error) {
	if strings.ToLower(strings.TrimSpace(dataType)) != "zstd" {
		if len(data) > maxThreadBytes {
			return nil, fmt.Errorf("thread exceeds %d bytes", maxThreadBytes)
		}
		return data, nil
	}
	if zstdDecoder == nil {
		return nil, fmt.Errorf("zstd decoder unavailable")
	}
	raw, err := zstdDecoder.DecodeAll(data, nil)
	if err != nil {
		return nil, err
	}
	if len(raw) > maxThreadBytes {
		return nil, fmt.Errorf("decompressed thread exceeds %d bytes", maxThreadBytes)
	}
	return raw, nil
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	diag := opts.Diagnostics
	roots := paths.ResolveAll("zed.threads")
	if len(roots) == 0 {
		return nil, nil
	}
	var out []contract.Session
	seen := map[string]bool{}
	for _, dbPath := range roots {
		db, cleanup, err := sqlitesafe.Open(dbPath, sqlitesafe.DefaultOptions())
		if err != nil {
			return nil, err
		}
		cols, err := tableColumns(db, "threads")
		if err != nil {
			cleanup()
			return nil, err
		}
		if !cols["id"] || !cols["updated_at"] || !cols["data_type"] || !cols["data"] {
			cleanup()
			if diag != nil {
				diag.AddCount("malformed-thread-schema", 1, "Zed threads table schema is missing required columns")
			}
			continue
		}
		query := fmt.Sprintf(`SELECT id, %s, %s, %s, %s, %s FROM threads ORDER BY updated_at ASC LIMIT %d`,
			sqlCol(cols, "updated_at"),
			sqlCol(cols, "created_at"),
			sqlCol(cols, "parent_id"),
			sqlCol(cols, "data_type"),
			sqlCol(cols, "data"),
			maxThreads+1,
		)
		rows, err := db.Query(query)
		if err != nil {
			cleanup()
			return nil, err
		}
		rowCount := 0
		for rows.Next() {
			rowCount++
			if rowCount > maxThreads {
				if diag != nil {
					diag.AddCount("session-limit-reached", 1, "additional Zed threads skipped")
				}
				break
			}
			var id string
			var updated, created, parent, dataType sql.NullString
			var data []byte
			if err := rows.Scan(&id, &updated, &created, &parent, &dataType, &data); err != nil {
				if diag != nil {
					diag.AddCount("malformed-thread-row", 1, "Zed thread row skipped")
				}
				continue
			}
			id = strings.TrimSpace(id)
			if id == "" || len(data) == 0 {
				if diag != nil {
					diag.AddCount("malformed-thread-row", 1, "Zed thread row missing identity or data")
				}
				continue
			}
			raw, err := decode(data, dataType.String)
			if err != nil {
				if diag != nil {
					diag.AddCount("zstd-decode-failed", 1, "compressed thread blobs skipped")
				}
				continue
			}
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
				if diag != nil {
					diag.AddCount("malformed-thread-json", 1, "thread JSON blobs skipped")
				}
				continue
			}
			sess := parseThread(id, doc, updated.String, created.String, parent.String, dbPath, opts.Attribution, diag)
			if sess == nil || beforeSince(sess, opts.SinceMillis) {
				continue
			}
			key := strings.ToLower(sess.ExternalSessionID)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, *sess)
		}
		rowErr := rows.Err()
		_ = rows.Close()
		cleanup()
		if rowErr != nil {
			return out, rowErr
		}
	}
	return out, nil
}

// ── thread document parsing ─────────────────────────────────────────

type zedUsage struct {
	input, output, cacheRead, cacheWrite int64
}

func (u zedUsage) any() bool {
	return u.input > 0 || u.output > 0 || u.cacheRead > 0 || u.cacheWrite > 0
}

type zedModel struct {
	provider string
	model    string
}

type zedMessageState struct {
	sawContent          bool
	currentUserID       string
	toolCountsByUser    map[string]int
	assistantToolCounts map[int]int
}

type zedCallMeta struct {
	tool   string
	kind   string
	class  string
	callID string
}

type zedResultSpec struct {
	callID         string
	toolName       string
	isError        bool
	output         string
	structuredExit *int
}

type zedActionBuilder struct {
	sessionID   string
	sourcePath  string
	diag        *sources.Diagnostics
	actions     []contract.ActionEvent
	calls       map[string]zedCallMeta
	resultSeen  map[string]bool
	pending     map[string]zedResultSpec
	seq         int
	syntheticID int
	toolCalls   int
	limitDiag   bool
}

func newActionBuilder(sessionID, sourcePath string, diag *sources.Diagnostics) *zedActionBuilder {
	return &zedActionBuilder{
		sessionID:  sessionID,
		sourcePath: sourcePath,
		diag:       diag,
		calls:      map[string]zedCallMeta{},
		resultSeen: map[string]bool{},
		pending:    map[string]zedResultSpec{},
	}
}

func (b *zedActionBuilder) sourceRef() *contract.SourceRef {
	return &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)}
}

func (b *zedActionBuilder) canEmit() bool {
	if len(b.actions) < maxActions {
		return true
	}
	if !b.limitDiag {
		b.limitDiag = true
		b.diag.AddCount("action-limit-reached", 1, "additional Zed actions skipped")
	}
	return false
}

func parseThread(id string, doc map[string]any, rowUpdated, rowCreated, rowParent, dbPath string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	version := ""
	if v, ok := doc["version"].(string); ok {
		version = strings.TrimSpace(v)
		if version != "" && version != "0.3.0" && version != "0.2.0" && version != "0.1.0" && version != "1.0.0" {
			diag.AddCount("unsupported-thread-version", 1, "unsupported Zed thread JSON version skipped")
			return nil
		}
	}
	updatedTS := firstNormalizedTS(rowUpdated, sources.Str(doc, "updated_at"))
	createdTS := firstNormalizedTS(rowCreated, sources.Str(doc, "updated_at"))
	if updatedTS == "" {
		updatedTS = createdTS
	}
	if createdTS == "" {
		createdTS = updatedTS
	}
	if updatedTS == "" {
		diag.AddCount("malformed-thread-timestamp", 1, "Zed thread timestamp missing or invalid")
		return nil
	}
	endedTS := updatedTS
	startedTS := createdTS
	if startMS, ok := parseTSMS(startedTS); ok {
		if endMS, ok2 := parseTSMS(endedTS); ok2 && endMS < startMS {
			endedTS = startedTS
		}
	}

	model := parseModel(doc["model"])
	provider := model.provider
	if provider == "" {
		provider = providerForZedModel(model.model)
	}
	if provider == "" {
		provider = "zed"
	}

	parentRaw := firstNonEmpty(
		strings.TrimSpace(rowParent),
		nestedString(doc, "subagent_context", "parent_thread_id"),
	)
	if parentRaw == id {
		parentRaw = ""
	}
	depth := int(nestedNumber(doc, "subagent_context", "depth"))
	isChild := parentRaw != "" || depth > 0
	sessionID := sources.SessionID(slug, id)
	parentSessionID := ""
	if parentRaw != "" {
		parentSessionID = sources.SessionID(slug, parentRaw)
	}

	prompts := sources.NewPromptScanner()
	promptEligible := !isChild
	b := newActionBuilder(sessionID, dbPath, diag)
	state := &zedMessageState{
		toolCountsByUser:    map[string]int{},
		assistantToolCounts: map[int]int{},
	}
	malformedMessages := 0
	if msgsRaw, ok := doc["messages"]; ok && msgsRaw != nil {
		msgs, ok := msgsRaw.([]any)
		if !ok {
			diag.AddCount("malformed-thread-messages", 1, "Zed thread messages field is not an array")
		} else {
			for idx, rawMsg := range msgs {
				if idx >= maxMessagesPerThread {
					diag.AddCount("message-limit-reached", 1, "additional Zed thread messages skipped")
					break
				}
				if s, ok := rawMsg.(string); ok {
					if strings.EqualFold(strings.TrimSpace(s), "Resume") {
						continue
					}
					malformedMessages++
					continue
				}
				msg, ok := rawMsg.(map[string]any)
				if !ok {
					malformedMessages++
					continue
				}
				if processMessage(b, state, msg, idx, endedTS, prompts, promptEligible, diag) {
					malformedMessages++
				}
			}
		}
	}
	if malformedMessages > 0 {
		diag.AddCount("malformed-thread-message", malformedMessages, "Zed thread messages skipped")
	}

	usageTurns, usagePresent := buildUsageTurns(id, doc, b, state, provider, model.model, endedTS, diag)
	if usagePresent {
		state.sawContent = true
	}
	if !state.sawContent && len(b.actions) == 0 && len(usageTurns) == 0 {
		return nil
	}
	turns := usageTurns
	if len(turns) == 0 {
		rollup := contract.Turn{
			TurnID:        "session_rollup",
			TS:            endedTS,
			ModelProvider: redact.Cap(redact.Text(provider), 200),
			ModelSlug:     redact.Cap(redact.Text(strings.TrimSpace(model.model)), 200),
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
	sess := &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(id, 200),
		Attribution:       attr,
		StartedAt:         startedTS,
		EndedAt:           endedTS,
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     prompts.Hits(),
		ParentSessionID:   parentSessionID,
	}
	if isChild {
		sess.SubAgentID = redact.Cap(redact.Text(id), 200)
	}
	return sess
}

// processMessage returns true when the message shape was malformed.
func processMessage(b *zedActionBuilder, state *zedMessageState, msg map[string]any, idx int, ts string, prompts *sources.PromptScanner, promptEligible bool, diag *sources.Diagnostics) bool {
	if v, ok := msg["User"]; ok {
		user, ok := v.(map[string]any)
		if !ok {
			return true
		}
		state.currentUserID = strings.TrimSpace(sources.Str(user, "id"))
		content, ok := user["content"].([]any)
		if !ok && user["content"] != nil {
			// A single string is tolerated as a legacy/loose text content shape.
			if s, ok := user["content"].(string); ok {
				if strings.TrimSpace(s) != "" {
					state.sawContent = true
					if promptEligible {
						prompts.ScanText(s)
					}
				}
				return false
			}
		}
		for _, raw := range content {
			part, ok := raw.(map[string]any)
			if !ok {
				if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" {
					state.sawContent = true
					if promptEligible {
						prompts.ScanText(s)
					}
				}
				continue
			}
			if text, ok := part["Text"].(string); ok {
				if strings.TrimSpace(text) != "" {
					state.sawContent = true
					if promptEligible {
						prompts.ScanText(text)
					}
				}
				continue
			}
			if _, ok := part["Mention"]; ok {
				state.sawContent = true
				continue
			}
			if _, ok := part["Image"]; ok {
				state.sawContent = true
				continue
			}
		}
		return false
	}
	if v, ok := msg["Agent"]; ok {
		agent, ok := v.(map[string]any)
		if !ok {
			return true
		}
		state.sawContent = true
		callsInMessage := 0
		if content, ok := agent["content"].([]any); ok {
			for _, raw := range content {
				part, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				if _, ok := part["Text"]; ok {
					continue
				}
				if _, ok := part["Thinking"]; ok {
					continue
				}
				if _, ok := part["RedactedThinking"]; ok {
					continue
				}
				if tu, ok := part["ToolUse"].(map[string]any); ok {
					if id, name, args, ok := parseCurrentToolUse(tu); ok {
						callsInMessage++
						b.addCall(id, name, args, ts)
					}
				}
			}
		}
		if callsInMessage > 0 {
			if state.currentUserID != "" {
				state.toolCountsByUser[state.currentUserID] += callsInMessage
			}
			state.assistantToolCounts[idx] += callsInMessage
		}
		if rawResults, ok := agent["tool_results"]; ok && rawResults != nil {
			switch results := rawResults.(type) {
			case map[string]any:
				keys := make([]string, 0, len(results))
				for k := range results {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					if rm, ok := results[k].(map[string]any); ok {
						if spec, ok := parseCurrentResult(rm, k); ok {
							b.addResult(spec, ts)
						}
					}
				}
			case []any:
				for _, raw := range results {
					if rm, ok := raw.(map[string]any); ok {
						if spec, ok := parseCurrentResult(rm, ""); ok {
							b.addResult(spec, ts)
						}
					}
				}
			}
		}
		return false
	}
	if _, ok := msg["Resume"]; ok {
		return false
	}
	if _, ok := msg["Compaction"]; ok {
		return false
	}
	if _, ok := msg["role"]; ok {
		return processLegacyMessage(b, state, msg, idx, ts, prompts, promptEligible, diag)
	}
	// Unknown externally-tagged variants are skipped without scanning/emitting.
	if len(msg) == 1 {
		return false
	}
	return true
}

func processLegacyMessage(b *zedActionBuilder, state *zedMessageState, msg map[string]any, idx int, ts string, prompts *sources.PromptScanner, promptEligible bool, diag *sources.Diagnostics) bool {
	role := strings.ToLower(strings.TrimSpace(sources.Str(msg, "role")))
	hidden, _ := msg["is_hidden"].(bool)
	switch role {
	case "user":
		scanned := false
		if segmentsRaw, ok := msg["segments"].([]any); ok {
			for _, raw := range segmentsRaw {
				seg, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				typ := strings.ToLower(strings.TrimSpace(sources.Str(seg, "type")))
				if typ != "text" {
					continue
				}
				text := sources.Str(seg, "text")
				if strings.TrimSpace(text) == "" {
					continue
				}
				state.sawContent = true
				scanned = true
				if promptEligible && !hidden {
					prompts.ScanText(text)
				}
			}
		}
		if !scanned {
			if text := sources.Str(msg, "text"); strings.TrimSpace(text) != "" {
				state.sawContent = true
				if promptEligible && !hidden {
					prompts.ScanText(text)
				}
			}
		}
		if strings.TrimSpace(sources.Str(msg, "context")) != "" {
			state.sawContent = true
		}
		return false
	case "assistant":
		state.sawContent = true
		calls := 0
		if toolUses, ok := msg["tool_uses"].([]any); ok {
			for _, raw := range toolUses {
				tu, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				if id, name, args, ok := parseLegacyToolUse(tu); ok {
					calls++
					b.addCall(id, name, args, ts)
				}
			}
		}
		if calls > 0 {
			state.assistantToolCounts[idx] += calls
		}
		if results, ok := msg["tool_results"].([]any); ok {
			for _, raw := range results {
				rm, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				if spec, ok := parseLegacyResult(rm, ""); ok {
					b.addResult(spec, ts)
				}
			}
		}
		return false
	case "system":
		return false
	default:
		if role == "" {
			return true
		}
		return false
	}
}

// ── tool uses, results, and action classification ──────────────────

func parseCurrentToolUse(tu map[string]any) (string, string, map[string]any, bool) {
	name := strings.TrimSpace(sources.Str(tu, "name"))
	if name == "" {
		return "", "", nil, false
	}
	id := strings.TrimSpace(sources.Str(tu, "id"))
	var args map[string]any
	if v, ok := tu["input"]; ok {
		args = zedToolInputMap(v)
	}
	if len(args) == 0 {
		if raw := strings.TrimSpace(sources.Str(tu, "raw_input")); raw != "" {
			args = parseArgs(raw)
		}
	}
	return id, name, args, true
}

func parseLegacyToolUse(tu map[string]any) (string, string, map[string]any, bool) {
	name := strings.TrimSpace(sources.Str(tu, "name"))
	if name == "" {
		return "", "", nil, false
	}
	id := strings.TrimSpace(sources.Str(tu, "id"))
	args := parseArgs(tu["input"])
	return id, name, args, true
}

func zedToolInputMap(v any) map[string]any {
	switch inp := v.(type) {
	case map[string]any:
		if typ, hasType := inp["type"].(string); hasType {
			if val, hasValue := inp["value"]; hasValue {
				switch strings.ToLower(strings.TrimSpace(typ)) {
				case "json":
					if m, ok := val.(map[string]any); ok {
						return m
					}
					return nil
				case "text":
					if s, ok := val.(string); ok {
						return parseArgs(s)
					}
					return nil
				default:
					if m, ok := val.(map[string]any); ok {
						return m
					}
					return nil
				}
			}
		}
		return inp
	case string:
		return parseArgs(inp)
	}
	return nil
}

func parseCurrentResult(rm map[string]any, fallbackID string) (zedResultSpec, bool) {
	callID := firstNonEmpty(sources.Str(rm, "tool_use_id"), sources.Str(rm, "toolUseId"), fallbackID)
	if callID == "" {
		return zedResultSpec{}, false
	}
	isError, _ := rm["is_error"].(bool)
	text := zedFlattenText(rm["content"])
	if output := zedFlattenText(rm["output"]); output != "" && output != text {
		if text != "" {
			text += "\n" + output
		} else {
			text = output
		}
	}
	structured := zedStructuredExit(rm["output"])
	if structured == nil {
		structured = zedStructuredExit(rm)
	}
	return zedResultSpec{
		callID:         strings.TrimSpace(callID),
		toolName:       strings.TrimSpace(sources.Str(rm, "tool_name")),
		isError:        isError,
		output:         text,
		structuredExit: structured,
	}, true
}

func parseLegacyResult(rm map[string]any, fallbackID string) (zedResultSpec, bool) {
	callID := firstNonEmpty(sources.Str(rm, "tool_use_id"), sources.Str(rm, "toolUseId"), fallbackID)
	if callID == "" {
		return zedResultSpec{}, false
	}
	isError, _ := rm["is_error"].(bool)
	text := zedFlattenText(rm["content"])
	if out := zedFlattenText(rm["output"]); out != "" && out != text {
		if text != "" {
			text += "\n" + out
		} else {
			text = out
		}
	}
	structured := zedStructuredExit(rm["output"])
	if structured == nil {
		structured = zedStructuredExit(rm)
	}
	return zedResultSpec{
		callID:         strings.TrimSpace(callID),
		toolName:       "",
		isError:        isError,
		output:         text,
		structuredExit: structured,
	}, true
}

func zedFlattenText(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []any:
		var parts []string
		for _, raw := range x {
			if s := strings.TrimSpace(zedFlattenText(raw)); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, "\n")
	case map[string]any:
		if s, ok := x["Text"].(string); ok {
			return s
		}
		if typ, ok := x["type"].(string); ok && strings.EqualFold(strings.TrimSpace(typ), "text") {
			if s, ok := x["text"].(string); ok {
				return s
			}
		}
		if s, ok := x["content"].(string); ok {
			return s
		}
		if s, ok := x["output"].(string); ok {
			return s
		}
		if s, ok := x["stdout"].(string); ok {
			return s
		}
		if s, ok := x["stderr"].(string); ok {
			return s
		}
		if s, ok := x["raw_output"].(string); ok {
			return s
		}
		// Avoid serializing arbitrary payloads; only collect recognized text fields above.
		return ""
	}
	return ""
}

func zedStructuredExit(v any) *int {
	switch x := v.(type) {
	case map[string]any:
		for _, key := range []string{"exit_code", "exitCode"} {
			if n, ok := intValue(x[key]); ok && n >= math.MinInt32 && n <= math.MaxInt32 {
				code := int(n)
				return &code
			}
		}
		if nested, ok := x["output"].(map[string]any); ok {
			return zedStructuredExit(nested)
		}
		if nested, ok := x["result"].(map[string]any); ok {
			return zedStructuredExit(nested)
		}
	}
	return nil
}

func zedLastExitCode(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	matches := zedExitCodeRe.FindAllStringSubmatch(text, -1)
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

func zedResultExit(kind string, result zedResultSpec) *int {
	if kind == "bash" {
		if result.structuredExit != nil {
			v := *result.structuredExit
			return &v
		}
		if code, ok := zedLastExitCode(result.output); ok {
			v := code
			return &v
		}
	}
	if result.isError {
		v := 1
		return &v
	}
	if kind == "bash" {
		lower := strings.ToLower(result.output)
		for _, marker := range []string{
			"timed out",
			"user stopped",
			"terminated unexpectedly",
			"command cancelled",
			"command canceled",
		} {
			if strings.Contains(lower, marker) {
				return nil
			}
		}
		v := 0
		return &v
	}
	return nil
}

func normalizeZedToolName(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch {
	case strings.HasPrefix(lower, "mcp__"):
		return name
	case strings.HasPrefix(lower, "mcp:"):
		rest := strings.ReplaceAll(strings.TrimSpace(name)[4:], ":", "__")
		return "mcp__" + rest
	}
	switch lower {
	case "terminal", "sandboxed_terminal":
		return "Bash"
	case "edit_file":
		return "Edit"
	case "write_file":
		return "Write"
	case "read_file":
		return "Read"
	case "grep":
		return "Grep"
	case "find_path", "list_directory":
		return "Glob"
	case "search_web", "web_search", "fetch":
		return "FetchURL"
	case "spawn_agent":
		return "Subagent"
	case "apply_code_action", "rename_symbol", "move_path", "copy_path", "delete_path":
		return "Edit"
	case "create_directory":
		return "Write"
	case "get_code_actions", "go_to_definition", "find_references":
		return "Grep"
	case "diagnostics":
		return "Read"
	default:
		return name
	}
}

func zedToolInput(rawName string, args map[string]any) string {
	if len(args) == 0 {
		return ""
	}
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := zedScalarString(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(rawName)) {
	case "terminal", "sandboxed_terminal":
		return get("command")
	case "edit_file", "write_file", "read_file", "list_directory", "create_directory", "delete_path", "diagnostics":
		return get("path")
	case "grep":
		return get("regex", "include_pattern")
	case "find_path":
		return get("glob")
	case "fetch":
		return get("url")
	case "search_web", "web_search":
		return get("query")
	case "spawn_agent":
		return get("label")
	case "create_thread":
		return get("title")
	case "ask_user":
		return get("question")
	case "skill":
		return get("name")
	case "move_path", "copy_path":
		return get("source_path", "destination_path")
	case "apply_code_action":
		return get("index")
	case "go_to_definition", "find_references", "get_code_actions", "rename_symbol":
		if symbol := sources.Sub(args, "symbol"); symbol != nil {
			if s := zedScalarString(symbol["file_path"]); s != "" {
				return s
			}
			if s := zedScalarString(symbol["symbol_name"]); s != "" {
				return s
			}
		}
		return get("file_path", "symbol_name")
	case "list_agents_and_models":
		return ""
	default:
		if s := strings.TrimSpace(sources.PrimaryInput(args)); s != "" {
			return s
		}
		return get(
			"command", "cmd", "file_path", "filepath", "path", "url", "uri",
			"query", "pattern", "question", "title", "name", "id", "source_path",
		)
	}
}

func zedScalarString(v any) string {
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

func (b *zedActionBuilder) addCall(id, name string, args map[string]any, ts string) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	callID := strings.TrimSpace(id)
	if callID == "" {
		b.syntheticID++
		callID = "zed:call:" + strconv.Itoa(b.syntheticID)
	}
	key := strings.ToLower(callID)
	if _, exists := b.calls[key]; exists {
		return
	}
	b.toolCalls++
	normalized := normalizeZedToolName(name)
	input := zedToolInput(name, args)
	kind, class, redactedInput, signals := sources.Classify(normalized, input)
	toolName := redact.Cap(redact.Text(name), 200)
	capCallID := redact.Cap(redact.Text(callID), 200)
	meta := zedCallMeta{tool: toolName, kind: kind, class: class, callID: capCallID}
	b.calls[key] = meta
	if b.canEmit() {
		action := contract.ActionEvent{
			EventID:     sources.EventID(b.sessionID, "threads", b.seq),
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
	if pending, ok := b.pending[key]; ok {
		delete(b.pending, key)
		b.emitResult(key, meta, pending, ts)
	}
}

func (b *zedActionBuilder) addResult(spec zedResultSpec, ts string) {
	callID := strings.TrimSpace(spec.callID)
	if callID == "" {
		return
	}
	key := strings.ToLower(callID)
	if meta, ok := b.calls[key]; ok {
		b.emitResult(key, meta, spec, ts)
		return
	}
	if _, exists := b.pending[key]; !exists {
		b.pending[key] = spec
	}
}

func (b *zedActionBuilder) emitResult(key string, meta zedCallMeta, spec zedResultSpec, ts string) {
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
		EventID:    sources.EventID(b.sessionID, "threads", b.seq),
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
	if exit := zedResultExit(meta.kind, spec); exit != nil {
		v := *exit
		result.ExitCode = &v
	}
	b.actions = append(b.actions, result)
	b.seq++
}

// ── usage and rollup turns ──────────────────────────────────────────

type zedUsageEntry struct {
	key   string
	index int
	usage zedUsage
}

func (u zedUsage) add(other zedUsage) zedUsage {
	return zedUsage{
		input:      u.input + other.input,
		output:     u.output + other.output,
		cacheRead:  u.cacheRead + other.cacheRead,
		cacheWrite: u.cacheWrite + other.cacheWrite,
	}
}

func parseZedUsage(v any) (zedUsage, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return zedUsage{}, false
	}
	return zedUsage{
		input:      nonNegValue(m["input_tokens"]),
		output:     nonNegValue(m["output_tokens"]),
		cacheRead:  nonNegValue(m["cache_read_input_tokens"]),
		cacheWrite: nonNegValue(m["cache_creation_input_tokens"]),
	}, true
}

func buildUsageTurns(id string, doc map[string]any, b *zedActionBuilder, state *zedMessageState, provider, model, ts string, diag *sources.Diagnostics) ([]contract.Turn, bool) {
	var entries []zedUsageEntry
	isArray := false
	if raw, ok := doc["request_token_usage"]; ok && raw != nil {
		switch t := raw.(type) {
		case map[string]any:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				u, ok := parseZedUsage(t[k])
				if !ok {
					diag.AddCount("malformed-thread-usage", 1, "Zed request token usage entry skipped")
					continue
				}
				entries = append(entries, zedUsageEntry{key: k, usage: u})
			}
		case []any:
			isArray = true
			for i, rawEntry := range t {
				u, ok := parseZedUsage(rawEntry)
				if !ok {
					diag.AddCount("malformed-thread-usage", 1, "Zed request token usage entry skipped")
					continue
				}
				entries = append(entries, zedUsageEntry{index: i, usage: u})
			}
		default:
			diag.AddCount("malformed-thread-usage", 1, "Zed request token usage is malformed")
		}
	}
	var cumulative zedUsage
	hasCumulative := false
	if raw, ok := doc["cumulative_token_usage"]; ok && raw != nil {
		if u, ok := parseZedUsage(raw); ok {
			cumulative = u
			hasCumulative = true
		} else {
			diag.AddCount("malformed-thread-usage", 1, "Zed cumulative token usage is malformed")
		}
	}

	var turns []contract.Turn
	acc := zedUsage{}
	truncated := false
	addTurn := func(turnID string, u zedUsage, toolCount int) {
		if len(turns) >= maxTurns {
			if !truncated {
				truncated = true
				diag.AddCount("turn-limit-reached", 1, "additional Zed usage turns skipped")
			}
			return
		}
		turn := contract.Turn{
			TurnID:           redact.Cap(redact.Text(turnID), 200),
			TS:               ts,
			ModelProvider:    redact.Cap(redact.Text(provider), 200),
			ModelSlug:        redact.Cap(redact.Text(strings.TrimSpace(model)), 200),
			InputTokens:      u.input,
			OutputTokens:     u.output,
			CacheReadTokens:  u.cacheRead,
			CacheWriteTokens: u.cacheWrite,
		}
		if toolCount > 0 {
			tc := toolCount
			turn.ToolCallCount = &tc
		}
		turns = append(turns, turn)
	}
	for _, entry := range entries {
		if !entry.usage.any() {
			continue
		}
		acc = acc.add(entry.usage)
		turnID := id + ":" + entry.key
		toolCount := 0
		if isArray {
			turnID = id + ":request:" + strconv.Itoa(entry.index)
			toolCount = state.assistantToolCounts[entry.index]
		} else {
			toolCount = state.toolCountsByUser[entry.key]
		}
		addTurn(turnID, entry.usage, toolCount)
	}
	if hasCumulative {
		rem := zedUsage{}
		nonzero := false
		fields := []struct {
			cur, acc int64
			dst      *int64
		}{
			{cumulative.input, acc.input, &rem.input},
			{cumulative.output, acc.output, &rem.output},
			{cumulative.cacheRead, acc.cacheRead, &rem.cacheRead},
			{cumulative.cacheWrite, acc.cacheWrite, &rem.cacheWrite},
		}
		for _, f := range fields {
			d := f.cur - f.acc
			if d < 0 {
				d = 0
			}
			if d > 0 {
				nonzero = true
			}
			*f.dst = d
		}
		if nonzero {
			addTurn(id+":remainder", rem, 0)
		}
	}
	if len(turns) == 0 && hasCumulative && cumulative.any() {
		// Nonzero cumulative with no request entries still tops up as a rollup turn.
		addTurn(id+":remainder", cumulative, 0)
	}
	if len(turns) == 0 {
		return nil, false
	}
	return turns, true
}

// ── metadata and helper functions ───────────────────────────────────

func parseModel(v any) zedModel {
	m, ok := v.(map[string]any)
	if !ok {
		if s, ok := v.(string); ok {
			return zedModel{model: strings.TrimSpace(s)}
		}
		return zedModel{}
	}
	provider := strings.TrimSpace(sources.Str(m, "provider"))
	model := strings.TrimSpace(sources.Str(m, "model"))
	if model == "" {
		model = strings.TrimSpace(sources.Str(m, "id"))
	}
	return zedModel{provider: provider, model: model}
}

func providerForZedModel(model string) string {
	lower := strings.ToLower(strings.TrimSpace(model))
	if i := strings.Index(lower, "/"); i > 0 {
		lower = lower[i+1:]
	}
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
	case strings.Contains(lower, "llama"):
		return "meta"
	}
	return ""
}

func nestedString(m map[string]any, parent, key string) string {
	child := sources.Sub(m, parent)
	if child == nil {
		return ""
	}
	return strings.TrimSpace(sources.Str(child, key))
}

func nestedNumber(m map[string]any, parent, key string) float64 {
	child := sources.Sub(m, parent)
	if child == nil {
		return 0
	}
	if f, ok := child[key].(float64); ok && !math.IsNaN(f) && !math.IsInf(f, 0) {
		return f
	}
	return 0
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

func intValue(v any) (int64, bool) {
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
			return intValue(f)
		}
	}
	return 0, false
}

func nonNegValue(v any) int64 {
	n, ok := intValue(v)
	if !ok || n < 0 {
		return 0
	}
	return n
}

func firstNormalizedTS(values ...string) string {
	for _, value := range values {
		if ts := sources.NormalizeTS(value); ts != "" {
			return ts
		}
	}
	return ""
}

func parseTSMS(ts string) (int64, bool) {
	if ts == "" {
		return 0, false
	}
	tm, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		tm, err = time.Parse(time.RFC3339, ts)
	}
	if err != nil {
		return 0, false
	}
	return tm.UnixMilli(), true
}

func beforeSince(sess *contract.Session, sinceMillis int64) bool {
	if sinceMillis <= 0 || sess == nil {
		return false
	}
	ts := sess.EndedAt
	if ts == "" {
		ts = sess.StartedAt
	}
	if ms, ok := parseTSMS(ts); ok {
		return ms < sinceMillis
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
