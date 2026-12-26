// Package paseo reads Paseo's local daemon database.
//
// Paseo is a self-hosted orchestrator that launches and supervises other
// coding agents. Its home resolves from PASEO_HOME when non-blank (leading
// tilde expanded for "~" and "~/", relative values resolved from the working
// directory), otherwise ~/.paseo on every platform, and its state lives in
// <PASEO_HOME>/paseo.db. The database is opened through sensor/sqlitesafe
// bounded WAL-safe snapshots; symlinked/non-regular paths are refused.
//
// The agents table holds one record per agent (provider, cwd, labels,
// runtime model, timestamps). The timeline tables hold one projected history
// scope per root agent plus provider-subagent child scopes:
//   - timeline_rows row JSON carries user_message text directly and
//     tool_call metadata/details; streamed assistant_message/reasoning text
//     chunks live separately in timeline_text.
//   - Rewind retires rows without deleting them; rows remain stored with
//     retired_by set and are audited as recorded (rewound history is not
//     hidden).
//
// This adapter reads only the agents and timeline_rows columns needed for
// forensics. Assistant/reasoning text chunks are never decoded or emitted.
// Prompt-secret scanning is limited to genuine human user text in root
// sessions: root-scope user_message rows with non-empty item text, skipping
// rejected submitted prompts and leading <system-reminder> wrappers.
// Provider-subagent child scopes, delegated child agents carrying the
// paseo.parent-agent-id label, queued/injected agent messages projected by
// Paseo into tool_call rows, runtime/host prompt text (providerPromptText),
// images, assistant text/reasoning, tool arguments' file contents, tool
// results/outputs, and raw DB payloads are never prompt-scanned or emitted
// as prompt text.
//
// Tool calls become classified actions from Paseo's normalized underling
// detail (shell/read/edit/write/search/fetch/sub_agent/worktree_setup/plan/
// plain_text/unknown), preserving native call IDs, shell exit codes/output
// exit-code fallback, failed/canceled exit 1, explicit search/fetch
// durations, and worktree setup command expansion. Paseo stores no raw token
// counters (sessionMetrics/turnMetrics are preformatted display strings and
// are ignored), so each session emits one zero-token session_rollup carrying
// provider/model and total tool-call count. Child scopes and delegated
// child agents carry SubAgentId and ParentSessionId and their prompts are
// never scanned. Malformed rows, unsafe artifacts, and query failures emit
// content-free diagnostics.
package paseo

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
	"github.com/aperture-security/aperture/sensor/sqlitesafe"
)

const slug = "paseo"

const (
	maxSessions           = 2000
	maxRowsPerScope       = 50_000
	maxActions            = 5000
	maxAgentRecordBytes   = 4 * 1024 * 1024
	maxScopeDescriptorLen = 256 * 1024
	maxRowChars           = 2 * 1024 * 1024
	maxDurationMS         = 31_536_000_000
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func realFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular()
}

func (Adapter) Discover() bool {
	dbPath := paseoDBPath()
	return dbPath != "" && realFile(dbPath)
}

func baseHome() string {
	if runtime.GOOS == "windows" {
		if home := strings.TrimSpace(os.Getenv("USERPROFILE")); home != "" {
			return home
		}
	}
	if home := strings.TrimSpace(os.Getenv("HOME")); home != "" {
		return home
	}
	if home := strings.TrimSpace(os.Getenv("USERPROFILE")); home != "" {
		return home
	}
	home, _ := os.UserHomeDir()
	return home
}

func expandPaseoTilde(home, raw string) string {
	if raw == "~" {
		if home != "" {
			return home
		}
		return raw
	}
	if strings.HasPrefix(raw, "~/") && home != "" {
		return filepath.Join(home, raw[2:])
	}
	return raw
}

// paseoHomeDir mirrors resolvePaseoHome: a blank PASEO_HOME counts as unset,
// non-blank values expand "~"/"~/" and resolve relative to the working
// directory, and the default is ~/.paseo.
func paseoHomeDir() string {
	raw := os.Getenv("PASEO_HOME")
	if strings.TrimSpace(raw) == "" {
		raw = "~/.paseo"
	}
	raw = expandPaseoTilde(baseHome(), raw)
	if !filepath.IsAbs(raw) {
		if abs, err := filepath.Abs(raw); err == nil {
			raw = abs
		}
	}
	if raw == "" {
		return ""
	}
	return filepath.Clean(raw)
}

func paseoDBPath() string {
	home := paseoHomeDir()
	if home == "" {
		return ""
	}
	return filepath.Join(home, "paseo.db")
}

func parseISOMs(value string) int64 {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return 0
	}
	return t.UnixMilli()
}

func msToTS(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
}

func fileMtimeMS(path string) int64 {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return 0
	}
	return info.ModTime().UnixMilli()
}

func minPositive(values ...int64) int64 {
	var min int64
	for _, v := range values {
		if v > 0 && (min == 0 || v < min) {
			min = v
		}
	}
	return min
}

func maxPositive(values ...int64) int64 {
	var max int64
	for _, v := range values {
		if v > max {
			max = v
		}
	}
	return max
}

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

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func providerOrDefault(provider string) string {
	if strings.TrimSpace(provider) == "" {
		return slug
	}
	return strings.TrimSpace(provider)
}

type agentHead struct {
	id           string
	provider     string
	createdAt    string
	updatedAt    string
	lastActivity string
}

type agentRecord struct {
	ID             string            `json:"id"`
	Provider       string            `json:"provider"`
	Cwd            string            `json:"cwd"`
	Title          string            `json:"title"`
	CreatedAt      string            `json:"createdAt"`
	UpdatedAt      string            `json:"updatedAt"`
	LastActivityAt string            `json:"lastActivityAt"`
	Labels         map[string]string `json:"labels"`
	Internal       bool              `json:"internal"`
	Background     bool              `json:"background"`
	RuntimeInfo    *struct {
		Provider  string `json:"provider"`
		Model     string `json:"model"`
		SessionID string `json:"sessionId"`
	} `json:"runtimeInfo"`
	Config *struct {
		Model string `json:"model"`
	} `json:"config"`
}

type scopeHead struct {
	id           int64
	subagentID   string
	descriptor   string
	childRetired bool
}

type scopeDescriptor struct {
	ID             string `json:"id"`
	ParentAgentID  string `json:"parentAgentId"`
	ParentSubagent string `json:"parentSubagentId"`
	Provider       string `json:"provider"`
	Title          string `json:"title"`
	Description    string `json:"description"`
	Status         string `json:"status"`
	CreatedAt      string `json:"createdAt"`
	UpdatedAt      string `json:"updatedAt"`
	ToolCallID     string `json:"toolCallId"`
	Cwd            string `json:"cwd"`
	Subtitle       string `json:"subtitle"`
}

type paseoRow struct {
	Seq                int64           `json:"seq"`
	Timestamp          string          `json:"timestamp"`
	Item               paseoItem       `json:"item"`
	Provider           string          `json:"provider"`
	TurnID             string          `json:"turnId"`
	ProviderMessageID  string          `json:"providerMessageId"`
	ProviderPromptText string          `json:"providerPromptText"`
	Rejected           bool            `json:"rejected"`
	TurnMetrics        json.RawMessage `json:"turnMetrics"`
}

type paseoMCP struct {
	Server string `json:"server"`
	Tool   string `json:"tool"`
}

type paseoItem struct {
	Type            string            `json:"type"`
	Text            string            `json:"text"`
	MessageID       string            `json:"messageId"`
	ClientMessageID string            `json:"clientMessageId"`
	Images          []json.RawMessage `json:"images"`
	Author          json.RawMessage   `json:"author"`
	CallID          string            `json:"callId"`
	Name            string            `json:"name"`
	Status          string            `json:"status"`
	MCP             *paseoMCP         `json:"mcp"`
	Detail          json.RawMessage   `json:"detail"`
	Error           json.RawMessage   `json:"error"`
}

type paseoToolDetail struct {
	Type            string   `json:"type"`
	Command         string   `json:"command"`
	Cwd             string   `json:"cwd"`
	Output          string   `json:"output"`
	ExitCode        *int     `json:"exitCode"`
	FilePath        string   `json:"filePath"`
	Content         string   `json:"content"`
	OldString       string   `json:"oldString"`
	NewString       string   `json:"newString"`
	UnifiedDiff     string   `json:"unifiedDiff"`
	Query           string   `json:"query"`
	ToolName        string   `json:"toolName"`
	FilePaths       []string `json:"filePaths"`
	URL             string   `json:"url"`
	Prompt          string   `json:"prompt"`
	Result          string   `json:"result"`
	Code            *int     `json:"code"`
	DurationMs      *int64   `json:"durationMs"`
	DurationSeconds *float64 `json:"durationSeconds"`
	WorktreePath    string   `json:"worktreePath"`
	BranchName      string   `json:"branchName"`
	Log             string   `json:"log"`
	Commands        []struct {
		Index      int    `json:"index"`
		Command    string `json:"command"`
		Cwd        string `json:"cwd"`
		Log        string `json:"log"`
		Status     string `json:"status"`
		ExitCode   *int   `json:"exitCode"`
		DurationMs *int64 `json:"durationMs"`
	} `json:"commands"`
	SubAgentType   string          `json:"subAgentType"`
	Description    string          `json:"description"`
	ChildSessionID string          `json:"childSessionId"`
	Label          string          `json:"label"`
	Text           string          `json:"text"`
	Input          json.RawMessage `json:"input"`
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	diag := opts.Diagnostics
	dbPath := paseoDBPath()
	if dbPath == "" {
		return nil, nil
	}
	info, err := os.Lstat(dbPath)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-directory", 1, "Paseo home could not be inspected")
		}
		return nil, nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Paseo database refused")
		return nil, nil
	}
	db, cleanup, err := sqlitesafe.Open(dbPath, sqlitesafe.DefaultOptions())
	if err != nil {
		diag.AddCount("sqlite-open-failed", 1, "Paseo database could not be opened")
		return nil, nil
	}
	defer cleanup()

	agentCols, err := tableColumns(db, "agents")
	if err != nil || len(agentCols) == 0 || !agentCols["id"] {
		diag.AddCount("sqlite-query-failed", 1, "Paseo agents table unavailable")
		return nil, nil
	}
	scopeCols, err := tableColumns(db, "timeline_scopes")
	if err != nil || len(scopeCols) == 0 || !scopeCols["id"] || !scopeCols["agent_id"] || !scopeCols["subagent_id"] {
		diag.AddCount("sqlite-query-failed", 1, "Paseo timeline scope table unavailable")
		return nil, nil
	}
	rowCols, err := tableColumns(db, "timeline_rows")
	if err != nil || len(rowCols) == 0 || !rowCols["scope_id"] || !rowCols["seq_start"] || !rowCols["item_type"] || !rowCols["row"] {
		diag.AddCount("sqlite-query-failed", 1, "Paseo timeline row table unavailable")
		return nil, nil
	}
	orderBy := "id"
	if agentCols["created_at"] {
		orderBy = "created_at, id"
	}
	agentQuery := fmt.Sprintf(
		"SELECT %s FROM agents ORDER BY %s LIMIT %d",
		strings.Join([]string{
			sqlCol(agentCols, "id"),
			sqlCol(agentCols, "provider"),
			sqlCol(agentCols, "created_at"),
			sqlCol(agentCols, "updated_at"),
			sqlCol(agentCols, "last_activity_at"),
		}, ", "),
		orderBy,
		maxSessions+1,
	)
	rows, err := db.Query(agentQuery)
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "Paseo agents query failed")
		return nil, nil
	}
	var heads []agentHead
	tooManyAgents := false
	for rows.Next() {
		var id, provider, created, updated, activity sql.NullString
		if err := rows.Scan(&id, &provider, &created, &updated, &activity); err != nil {
			diag.AddCount("malformed-agent-row", 1, "Paseo agent row skipped")
			continue
		}
		if len(heads) >= maxSessions {
			tooManyAgents = true
			break
		}
		extID := strings.TrimSpace(id.String)
		if extID == "" {
			diag.AddCount("malformed-agent-row", 1, "Paseo agent row missing id")
			continue
		}
		heads = append(heads, agentHead{
			id:           extID,
			provider:     strings.TrimSpace(provider.String),
			createdAt:    strings.TrimSpace(created.String),
			updatedAt:    strings.TrimSpace(updated.String),
			lastActivity: strings.TrimSpace(activity.String),
		})
	}
	if err := rows.Err(); err != nil {
		diag.AddCount("sqlite-query-failed", 1, "Paseo agents query failed")
	}
	_ = rows.Close()
	if tooManyAgents {
		diag.AddCount("session-limit-reached", 1, "additional Paseo agents skipped")
	}

	seen := map[string]bool{}
	fileMS := fileMtimeMS(dbPath)
	var out []contract.Session
	limitHit := false
	for _, head := range heads {
		if limitHit {
			break
		}
		rec := readAgentRecord(db, agentCols, head.id, diag)
		extID := redact.Cap(redact.Text(head.id), 200)
		if extID == "" {
			diag.AddCount("malformed-agent-row", 1, "Paseo agent id invalid")
			continue
		}
		provider := firstNonEmpty(rec.Provider, head.provider)
		model := ""
		if rec.RuntimeInfo != nil {
			provider = firstNonEmpty(provider, rec.RuntimeInfo.Provider)
			model = strings.TrimSpace(rec.RuntimeInfo.Model)
		}
		if rec.Config != nil {
			model = firstNonEmpty(model, rec.Config.Model)
		}
		agentCreated := parseISOMs(firstNonEmpty(rec.CreatedAt, head.createdAt))
		agentUpdated := parseISOMs(firstNonEmpty(rec.UpdatedAt, head.updatedAt))
		agentActivity := parseISOMs(firstNonEmpty(rec.LastActivityAt, head.lastActivity))
		agentUpdated = maxPositive(agentUpdated, agentActivity)

		parentLabel := ""
		if rec.Labels != nil {
			parentLabel = strings.TrimSpace(rec.Labels["paseo.parent-agent-id"])
		}
		delegated := parentLabel != ""
		agentSubID := ""
		agentParentSessionID := ""
		if delegated {
			agentSubID = redact.Cap(redact.Text(extID), 200)
			agentParentSessionID = sources.SessionID(slug, redact.Cap(redact.Text(parentLabel), 200))
		}

		scopes := readScopes(db, scopeCols, head.id, diag)
		for _, scope := range scopes {
			if len(out) >= maxSessions {
				diag.AddCount("session-limit-reached", 1, "additional Paseo sessions skipped")
				limitHit = true
				break
			}
			var sess *contract.Session
			if scope.subagentID == "" {
				extKey := extID
				sess = parseScope(db, rowCols, dbPath, head.id, extID, extKey, scope, provider, model,
					agentCreated, agentUpdated, agentSubID, agentParentSessionID, !delegated, agentSubID, fileMS, opts, diag)
			} else {
				subIDRaw := redact.Cap(redact.Text(scope.subagentID), 200)
				if subIDRaw == "" {
					diag.AddCount("malformed-timeline-scope", 1, "Paseo child timeline scope missing subagent id")
					continue
				}
				extKey := extID + ":subagent:" + subIDRaw
				var desc scopeDescriptor
				if strings.TrimSpace(scope.descriptor) != "" {
					if err := json.Unmarshal([]byte(scope.descriptor), &desc); err != nil {
						diag.AddCount("malformed-scope-descriptor", 1, "Paseo child timeline descriptor malformed")
					}
				}
				childProvider := firstNonEmpty(desc.Provider, provider)
				descCreated := parseISOMs(desc.CreatedAt)
				descUpdated := parseISOMs(desc.UpdatedAt)
				baseCreated := descCreated
				if baseCreated <= 0 {
					baseCreated = agentCreated
				}
				baseUpdated := maxPositive(descUpdated, descCreated)
				if baseUpdated <= 0 {
					baseUpdated = agentUpdated
				}
				sess = parseScope(db, rowCols, dbPath, head.id, extID, extKey, scope, childProvider, model,
					baseCreated, baseUpdated, subIDRaw, sources.SessionID(slug, extID), false, subIDRaw, fileMS, opts, diag)
			}
			if sess == nil || seen[sess.ExternalSessionID] {
				continue
			}
			seen[sess.ExternalSessionID] = true
			out = append(out, *sess)
		}
	}
	return out, nil
}

func readAgentRecord(db *sql.DB, cols map[string]bool, id string, diag *sources.Diagnostics) agentRecord {
	var rec agentRecord
	if !cols["record_json"] {
		return rec
	}
	row := db.QueryRow(
		"SELECT CASE WHEN length(record_json) <= ? THEN record_json ELSE NULL END FROM agents WHERE id = ?",
		maxAgentRecordBytes, id,
	)
	var raw sql.NullString
	if err := row.Scan(&raw); err != nil {
		if err != sql.ErrNoRows {
			diag.AddCount("sqlite-query-failed", 1, "Paseo agent record query failed")
		}
		return rec
	}
	if !raw.Valid {
		diag.AddCount("oversized-agent-record", 1, "Paseo agent record over size limit skipped")
		return rec
	}
	if err := json.Unmarshal([]byte(raw.String), &rec); err != nil {
		diag.AddCount("malformed-agent-record", 1, "Paseo agent record malformed")
		return agentRecord{}
	}
	return rec
}

func readScopes(db *sql.DB, cols map[string]bool, agentID string, diag *sources.Diagnostics) []scopeHead {
	descExpr := "NULL"
	if cols["descriptor"] {
		descExpr = "CASE WHEN descriptor IS NULL OR length(descriptor) <= ? THEN descriptor ELSE NULL END"
	}
	childExpr := "0"
	if cols["child_retired"] {
		childExpr = "child_retired"
	}
	query := fmt.Sprintf(
		"SELECT id, subagent_id, %s, %s FROM timeline_scopes WHERE agent_id = ? "+
			"ORDER BY CASE WHEN subagent_id IS NULL THEN 0 ELSE 1 END, id LIMIT %d",
		descExpr, childExpr, maxSessions+1,
	)
	var rows *sql.Rows
	var err error
	if cols["descriptor"] {
		rows, err = db.Query(query, maxScopeDescriptorLen, agentID)
	} else {
		rows, err = db.Query(query, agentID)
	}
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "Paseo timeline scopes query failed")
		return nil
	}
	defer rows.Close()
	var out []scopeHead
	for rows.Next() {
		var id int64
		var subID, desc sql.NullString
		var retired sql.NullInt64
		if err := rows.Scan(&id, &subID, &desc, &retired); err != nil {
			diag.AddCount("malformed-timeline-scope", 1, "Paseo timeline scope skipped")
			continue
		}
		sub := strings.TrimSpace(subID.String)
		if id <= 0 || (subID.Valid && sub == "") {
			diag.AddCount("malformed-timeline-scope", 1, "Paseo timeline scope missing identity")
			continue
		}
		if len(out) >= maxSessions {
			diag.AddCount("session-limit-reached", 1, "additional Paseo timeline scopes skipped")
			break
		}
		out = append(out, scopeHead{
			id:           id,
			subagentID:   sub,
			descriptor:   desc.String,
			childRetired: retired.Valid && retired.Int64 != 0,
		})
	}
	if err := rows.Err(); err != nil {
		diag.AddCount("sqlite-query-failed", 1, "Paseo timeline scopes query failed")
	}
	return out
}

func parseScope(
	db *sql.DB,
	rowCols map[string]bool,
	dbPath, agentID, agentExtID, extKey string,
	scope scopeHead,
	provider, model string,
	baseStartMS, baseEndMS int64,
	subAgentID, parentSessionID string,
	promptEligible bool,
	actionSubAgentID string,
	fileMS int64,
	opts sources.ScanOpts,
	diag *sources.Diagnostics,
) *contract.Session {
	extID := redact.Cap(redact.Text(extKey), 200)
	if extID == "" {
		return nil
	}
	sessionID := sources.SessionID(slug, extID)
	fallbackMS := minPositive(baseStartMS, baseEndMS, fileMS)
	if fallbackMS <= 0 {
		fallbackMS = fileMS
	}

	rowExpr := "CASE WHEN length(row) <= ? THEN row ELSE NULL END"
	query := fmt.Sprintf(
		"SELECT seq_start, %s, %s, %s, %s, %s FROM timeline_rows WHERE scope_id = ? ORDER BY seq_start LIMIT %d",
		sqlCol(rowCols, "seq_end"),
		sqlCol(rowCols, "retired_by"),
		sqlCol(rowCols, "turn_id"),
		sqlCol(rowCols, "item_type"),
		rowExpr,
		maxRowsPerScope+1,
	)
	rows, err := db.Query(query, maxRowChars, scope.id)
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "Paseo timeline rows query failed")
		return nil
	}
	defer rows.Close()

	scanner := sources.NewPromptScanner()
	b := &actionBuilder{
		sessionID:  sessionID,
		sourcePath: dbPath,
		subAgentID: actionSubAgentID,
		diag:       diag,
	}
	sawContent := false
	malformedRows := 0
	oversizedRows := 0
	rowCount := 0
	var minEventMS, maxEventMS int64
	observeTime := func(ms int64) {
		if ms <= 0 {
			return
		}
		if minEventMS == 0 || ms < minEventMS {
			minEventMS = ms
		}
		if ms > maxEventMS {
			maxEventMS = ms
		}
	}
	for rows.Next() {
		rowCount++
		if rowCount > maxRowsPerScope {
			diag.AddCount("event-limit-reached", 1, "additional Paseo timeline rows skipped")
			break
		}
		var seqStart int64
		var seqEnd, retiredBy sql.NullInt64
		var turnID, itemType, rawRow sql.NullString
		if err := rows.Scan(&seqStart, &seqEnd, &retiredBy, &turnID, &itemType, &rawRow); err != nil {
			malformedRows++
			continue
		}
		if !rawRow.Valid {
			oversizedRows++
			continue
		}
		var row paseoRow
		if err := json.Unmarshal([]byte(rawRow.String), &row); err != nil || row.Item.Type == "" {
			malformedRows++
			continue
		}
		if types := strings.TrimSpace(itemType.String); types != "" && row.Item.Type != types {
			malformedRows++
			continue
		}
		tsMS := int64(0)
		if strings.TrimSpace(row.Timestamp) != "" {
			tsMS = parseISOMs(row.Timestamp)
			if tsMS <= 0 {
				malformedRows++
				continue
			}
		} else {
			tsMS = fallbackMS
		}
		observeTime(tsMS)
		ts := msToTS(tsMS)

		switch row.Item.Type {
		case "user_message":
			if row.Item.Text != "" || len(row.Item.Images) > 0 {
				sawContent = true
			}
			if promptEligible && !row.Rejected && row.Item.Text != "" {
				if text := stripLeadingSystemReminders(row.Item.Text); text != "" {
					scanner.ScanText(text)
				}
			}
		case "assistant_message", "reasoning":
			sawContent = true
		case "error", "notification":
			sawContent = true
		case "tool_call":
			sawContent = true
			emitToolCallRow(b, row, ts, tsMS)
		}
	}
	if err := rows.Err(); err != nil {
		diag.AddCount("read-error", 1, "Paseo timeline row stream ended early")
	}
	if malformedRows > 0 {
		diag.AddCount("malformed-event-row", malformedRows, "malformed Paseo timeline events skipped")
	}
	if oversizedRows > 0 {
		diag.AddCount("oversized-event-row", oversizedRows, "oversized Paseo timeline events skipped")
	}
	if !sawContent && len(b.actions) == 0 && scanner.Hits() == nil {
		return nil
	}

	startMS := minPositive(baseStartMS, minEventMS, fallbackMS)
	if startMS <= 0 {
		diag.AddCount("malformed-session-timestamp", 1, "Paseo session timestamp missing")
		return nil
	}
	endMS := maxPositive(baseEndMS, maxEventMS, startMS)
	if endMS < startMS {
		endMS = startMS
	}
	if opts.SinceMillis > 0 && endMS < opts.SinceMillis {
		return nil
	}
	startedAt, endedAt := msToTS(startMS), msToTS(endMS)

	rollup := contract.Turn{
		TurnID:           "session_rollup",
		TS:               endedAt,
		ModelProvider:    redact.Cap(redact.Text(providerOrDefault(provider)), 200),
		ModelSlug:        redact.Cap(redact.Text(model), 200),
		InputTokens:      0,
		OutputTokens:     0,
		CacheReadTokens:  0,
		CacheWriteTokens: 0,
	}
	if b.toolCalls > 0 {
		tc := b.toolCalls
		rollup.ToolCallCount = &tc
	}
	actions := b.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	sess := &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: extID,
		Attribution:       opts.Attribution,
		StartedAt:         startedAt,
		EndedAt:           endedAt,
		Turns:             []contract.Turn{rollup},
		Actions:           actions,
		PromptSecrets:     scanner.Hits(),
	}
	if subAgentID != "" {
		sess.SubAgentID = redact.Cap(redact.Text(subAgentID), 200)
	}
	if parentSessionID != "" {
		sess.ParentSessionID = parentSessionID
	}
	return sess
}

func stripLeadingSystemReminders(text string) string {
	s := strings.TrimLeft(text, " \t\r\n")
	for {
		if !strings.HasPrefix(s, "<system-reminder>") {
			return strings.TrimSpace(s)
		}
		end := strings.Index(s, "</system-reminder>")
		if end < 0 {
			return ""
		}
		s = strings.TrimLeft(s[end+len("</system-reminder>"):], " \t\r\n")
	}
}

type actionBuilder struct {
	sessionID     string
	sourcePath    string
	subAgentID    string
	diag          *sources.Diagnostics
	actions       []contract.ActionEvent
	seq           int
	toolCalls     int
	limitReported bool
}

type toolCallSpec struct {
	toolName   string
	normalized string
	input      string
	callID     string
	status     string
	ts         string
	hasExit    bool
	exit       int
	durationMS int64
}

func (b *actionBuilder) ensureCapacity() bool {
	if len(b.actions) < maxActions {
		return true
	}
	if !b.limitReported {
		b.diag.AddCount("action-limit-reached", 1, "additional Paseo actions skipped")
		b.limitReported = true
	}
	return false
}

func (b *actionBuilder) sourceRef() *contract.SourceRef {
	return &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)}
}

func (b *actionBuilder) emit(spec toolCallSpec) {
	b.toolCalls++
	if !b.ensureCapacity() {
		return
	}
	callID := strings.TrimSpace(spec.callID)
	if callID == "" {
		callID = "paseo:call:" + strconv.Itoa(b.toolCalls)
	}
	callID = redact.Cap(redact.Text(callID), 200)
	toolName := redact.Cap(redact.Text(spec.toolName), 200)
	if toolName == "" {
		toolName = redact.Cap(redact.Text(spec.normalized), 200)
	}
	kind, class, input, signals := sources.Classify(spec.normalized, spec.input)
	call := contract.ActionEvent{
		EventID:     sources.EventID(b.sessionID, "events", b.seq),
		SessionID:   b.sessionID,
		Seq:         b.seq,
		TS:          spec.ts,
		ToolName:    toolName,
		Kind:        kind,
		ToolClass:   class,
		Input:       input,
		RiskSignals: signals,
		EventType:   contract.DefaultEventType(kind),
		ToolCallID:  callID,
		SourceType:  "artifact",
		Confidence:  "high",
		SourceRef:   b.sourceRef(),
	}
	if b.subAgentID != "" {
		call.SubAgentID = redact.Cap(redact.Text(b.subAgentID), 200)
	}
	if kind == "fetch" {
		call.TargetHost = sources.TargetHost(input)
	}
	if kind == "read" || kind == "edit" || kind == "write" {
		call.TargetPath = sources.TargetPath(input)
	}
	b.actions = append(b.actions, call)
	b.seq++

	status := strings.ToLower(strings.TrimSpace(spec.status))
	if status != "completed" && status != "failed" && status != "canceled" {
		return
	}
	if !b.ensureCapacity() {
		return
	}
	eventType := "tool.result"
	if kind == "bash" {
		eventType = "command.result"
	}
	result := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "events", b.seq),
		SessionID:  b.sessionID,
		Seq:        b.seq,
		TS:         spec.ts,
		ToolName:   toolName,
		Kind:       kind,
		ToolClass:  class,
		EventType:  eventType,
		ToolCallID: callID,
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  b.sourceRef(),
	}
	if b.subAgentID != "" {
		result.SubAgentID = redact.Cap(redact.Text(b.subAgentID), 200)
	}
	if spec.hasExit {
		v := spec.exit
		result.ExitCode = &v
	}
	if spec.durationMS > 0 && spec.durationMS <= maxDurationMS {
		v := spec.durationMS
		result.DurationMS = &v
	}
	b.actions = append(b.actions, result)
	b.seq++
}

func emitToolCallRow(b *actionBuilder, row paseoRow, ts string, tsMS int64) {
	item := row.Item
	if strings.TrimSpace(item.Status) == "" && strings.TrimSpace(item.CallID) == "" {
		// Still record the row as an action; fields degrade to unknown tool.
	}
	var detail paseoToolDetail
	detailParsed := false
	if len(item.Detail) > 0 && string(item.Detail) != "null" {
		if err := json.Unmarshal(item.Detail, &detail); err == nil {
			detailParsed = true
		}
	}
	if !detailParsed {
		detail = paseoToolDetail{Type: "unknown"}
	}
	detailType := strings.ToLower(strings.TrimSpace(detail.Type))
	if detailType == "" {
		detailType = "unknown"
	}
	status := strings.ToLower(strings.TrimSpace(item.Status))
	rawName := strings.TrimSpace(item.Name)
	if rawName == "" && item.MCP != nil {
		rawName = firstNonEmpty(item.MCP.Tool, item.MCP.Server, "mcp")
	}
	if rawName == "" {
		rawName = firstNonEmpty(detailType, "tool")
	}
	if detailType == "worktree_setup" && len(detail.Commands) > 0 {
		for index, command := range detail.Commands {
			cmdStatus := strings.ToLower(strings.TrimSpace(command.Status))
			hasExit := false
			exitCode := 0
			if command.ExitCode != nil {
				hasExit = true
				exitCode = *command.ExitCode
			}
			if cmdStatus == "failed" && !hasExit {
				hasExit = true
				exitCode = 1
			}
			duration := int64(0)
			if command.DurationMs != nil && *command.DurationMs > 0 {
				duration = *command.DurationMs
			}
			suffix := command.Index
			if suffix <= 0 {
				suffix = index + 1
			}
			callID := redact.Cap(redact.Text(strings.TrimSpace(item.CallID)), 200)
			if callID == "" {
				callID = "paseo-worktree"
			}
			callID = fmt.Sprintf("%s:command:%d", callID, suffix)
			b.emit(toolCallSpec{
				toolName:   firstNonEmpty(rawName, "bash"),
				normalized: "bash",
				input:      command.Command,
				callID:     callID,
				status:     cmdStatus,
				ts:         ts,
				hasExit:    hasExit,
				exit:       exitCode,
				durationMS: duration,
			})
		}
		return
	}

	normalizedName := paseoToolNormalizedName(detailType, detail, rawName, item.MCP)
	input := paseoToolInput(detailType, detail)
	callID := strings.TrimSpace(item.CallID)
	if callID == "" {
		callID = fmt.Sprintf("paseo:call:%d", b.toolCalls+1)
	}

	hasExit := false
	exit := 0
	isError := status == "failed" || status == "canceled"
	if detailType == "shell" {
		if detail.ExitCode != nil {
			hasExit, exit = true, *detail.ExitCode
		} else if code, ok := lastExitCode(detail.Output); ok {
			hasExit, exit = true, code
		}
	}
	if isError && !hasExit {
		hasExit, exit = true, 1
	}
	duration := int64(0)
	if detail.DurationMs != nil && *detail.DurationMs > 0 {
		duration = *detail.DurationMs
	} else if detail.DurationSeconds != nil && *detail.DurationSeconds > 0 {
		ms := math.Round(*detail.DurationSeconds * 1000)
		if ms > 0 && ms <= maxDurationMS {
			duration = int64(ms)
		}
	}
	_ = tsMS
	b.emit(toolCallSpec{
		toolName:   rawName,
		normalized: normalizedName,
		input:      input,
		callID:     callID,
		status:     status,
		ts:         ts,
		hasExit:    hasExit,
		exit:       exit,
		durationMS: duration,
	})
}

func paseoToolNormalizedName(detailType string, detail paseoToolDetail, rawName string, mcp *paseoMCP) string {
	if mcp != nil && (strings.TrimSpace(mcp.Server) != "" || strings.TrimSpace(mcp.Tool) != "") {
		server := strings.TrimSpace(mcp.Server)
		tool := strings.TrimSpace(mcp.Tool)
		if server == "" {
			server = "mcp"
		}
		if tool == "" {
			tool = firstNonEmpty(rawName, "tool")
		}
		return "mcp__" + server + "__" + tool
	}
	switch detailType {
	case "shell":
		return "bash"
	case "read":
		return "read"
	case "edit":
		return "edit"
	case "write":
		return "write"
	case "search":
		if strings.EqualFold(detail.ToolName, "web_search") {
			return "web_fetch"
		}
		return firstNonEmpty(detail.ToolName, "search")
	case "fetch":
		return "web_fetch"
	case "sub_agent":
		return "subagent"
	case "worktree_setup":
		return "bash"
	default:
		return firstNonEmpty(rawName, detailType, "tool")
	}
}

func paseoToolInput(detailType string, detail paseoToolDetail) string {
	switch detailType {
	case "shell":
		return strings.TrimSpace(detail.Command)
	case "read", "edit", "write":
		return strings.TrimSpace(detail.FilePath)
	case "search":
		if strings.TrimSpace(detail.Query) != "" {
			return strings.TrimSpace(detail.Query)
		}
		for _, path := range detail.FilePaths {
			if strings.TrimSpace(path) != "" {
				return strings.TrimSpace(path)
			}
		}
		return ""
	case "fetch":
		return firstNonEmpty(detail.URL, detail.Prompt)
	case "sub_agent":
		return firstNonEmpty(detail.Description, detail.SubAgentType, detail.ChildSessionID)
	case "worktree_setup":
		return firstNonEmpty(detail.BranchName, detail.WorktreePath)
	case "plain_text":
		return firstNonEmpty(detail.Label, detail.Text)
	case "plan":
		return detail.Text
	case "unknown":
		return inputFromRawArgs(detail.Input)
	default:
		return inputFromRawArgs(detail.Input)
	}
}

func inputFromRawArgs(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err == nil && obj != nil {
		return toolInputFromArgs(obj)
	}
	var str string
	if err := json.Unmarshal([]byte(trimmed), &str); err == nil {
		if inner := strings.TrimSpace(str); strings.HasPrefix(inner, "{") {
			if err := json.Unmarshal([]byte(inner), &obj); err == nil && obj != nil {
				return toolInputFromArgs(obj)
			}
		}
		return strings.TrimSpace(str)
	}
	return ""
}

func toolInputFromArgs(obj map[string]any) string {
	candidates := []map[string]any{}
	if op, ok := obj["operation"].(map[string]any); ok && op != nil {
		candidates = append(candidates, op)
	}
	candidates = append(candidates, obj)
	for _, key := range []string{"input", "args"} {
		if inner, ok := obj[key].(map[string]any); ok && inner != nil {
			candidates = append(candidates, inner)
		}
	}
	for _, m := range candidates {
		for _, key := range []string{"command", "cmd", "script", "commandLine", "command_line", "shell_command"} {
			if s := commandValue(m[key]); s != "" {
				return s
			}
		}
		for _, key := range []string{"file_path", "filePath", "absolute_path", "path", "notebook_path", "target_file", "source_path", "destination_path"} {
			if s, ok := m[key].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
		for _, key := range []string{"paths", "file_paths", "files"} {
			if arr, ok := m[key].([]any); ok {
				for _, item := range arr {
					if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
						return strings.TrimSpace(s)
					}
					if entry, ok := item.(map[string]any); ok {
						for _, pk := range []string{"file_path", "filePath", "path"} {
							if s, ok := entry[pk].(string); ok && strings.TrimSpace(s) != "" {
								return strings.TrimSpace(s)
							}
						}
					}
				}
			}
		}
		if edits, ok := m["edits"].([]any); ok {
			for _, item := range edits {
				if entry, ok := item.(map[string]any); ok {
					for _, pk := range []string{"file_path", "filePath", "path"} {
						if s, ok := entry[pk].(string); ok && strings.TrimSpace(s) != "" {
							return strings.TrimSpace(s)
						}
					}
				}
			}
		}
		for _, key := range []string{"patch", "patch_text"} {
			if s, ok := m[key].(string); ok && strings.TrimSpace(s) != "" {
				if p := extractPatchPath(s); p != "" {
					return p
				}
			}
		}
		for _, key := range []string{"url", "uri", "query", "queries", "pattern", "summary", "description", "prompt", "message", "title", "name", "tool", "capability"} {
			switch v := m[key].(type) {
			case string:
				if strings.TrimSpace(v) != "" {
					return strings.TrimSpace(v)
				}
			case []any:
				for _, item := range v {
					if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
						return strings.TrimSpace(s)
					}
				}
			}
		}
	}
	return ""
}

func commandValue(v any) string {
	switch c := v.(type) {
	case string:
		return strings.TrimSpace(c)
	case []any:
		var parts []string
		for _, raw := range c {
			s, ok := raw.(string)
			if !ok {
				return ""
			}
			parts = append(parts, s)
		}
		if len(parts) >= 3 {
			for i := 1; i < len(parts)-1; i++ {
				p := strings.TrimSpace(parts[i])
				if strings.HasPrefix(p, "-") && strings.Contains(strings.ToLower(p), "c") {
					return strings.Join(parts[i+1:], " ")
				}
			}
		}
		return strings.Join(parts, " ")
	}
	return ""
}

func extractPatchPath(text string) string {
	for _, line := range strings.Split(text, "\n") {
		for _, prefix := range []string{"*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: "} {
			if strings.HasPrefix(line, prefix) {
				if p := strings.TrimSpace(strings.TrimPrefix(line, prefix)); p != "" {
					return p
				}
			}
		}
	}
	return ""
}

func lastExitCode(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	needle := "exit code:"
	lower := strings.ToLower(text)
	idx := strings.LastIndex(lower, needle)
	if idx < 0 {
		return 0, false
	}
	rest := strings.TrimSpace(text[idx+len(needle):])
	end := 0
	for end < len(rest) && (rest[end] == '-' || (rest[end] >= '0' && rest[end] <= '9')) {
		end++
	}
	if end == 0 {
		return 0, false
	}
	code, err := strconv.Atoi(rest[:end])
	if err != nil || code < math.MinInt32 || code > math.MaxInt32 {
		return 0, false
	}
	return code, true
}
