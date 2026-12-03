// Package state is the sensor's local SQLite state: per-source cursors
// (watermarks) and the push outbox. Cursors advance ONLY after the server
// acks a batch — failed pushes retry losslessly.
package state

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

// DB wraps the sensor state store.
type DB struct {
	db *sql.DB
}

// Open creates/opens the state DB at dir/state.db with 0600 perms.
func Open(dir string) (*DB, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "state.db")
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(3000)")
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil && !os.IsNotExist(err) {
		db.Close()
		return nil, err
	}
	s := &DB{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *DB) migrate() error {
	_, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS cursors (
			source TEXT PRIMARY KEY,
			watermark_ms INTEGER NOT NULL DEFAULT 0
		);
		CREATE TABLE IF NOT EXISTS outbox (
			batch_id TEXT PRIMARY KEY,
			payload BLOB NOT NULL,
			created_ms INTEGER NOT NULL,
			attempts INTEGER NOT NULL DEFAULT 0
		);`)
	return err
}

func (s *DB) Close() error { return s.db.Close() }

// Cursor returns the watermark for a source (0 if never pushed).
func (s *DB) Cursor(source string) (int64, error) {
	var ms int64
	err := s.db.QueryRow(`SELECT watermark_ms FROM cursors WHERE source = ?`, source).Scan(&ms)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return ms, err
}

// AdvanceCursor moves a source watermark forward (never backward).
func (s *DB) AdvanceCursor(source string, ms int64) error {
	_, err := s.db.Exec(`
		INSERT INTO cursors (source, watermark_ms) VALUES (?, ?)
		ON CONFLICT(source) DO UPDATE SET watermark_ms = MAX(watermark_ms, excluded.watermark_ms)`,
		source, ms)
	return err
}

// Enqueue stages a sealed batch payload for push.
func (s *DB) Enqueue(batchID string, payload []byte, createdMS int64) error {
	_, err := s.db.Exec(`
		INSERT INTO outbox (batch_id, payload, created_ms) VALUES (?, ?, ?)
		ON CONFLICT(batch_id) DO NOTHING`, batchID, payload, createdMS)
	return err
}

// Pending returns staged batches oldest-first.
func (s *DB) Pending(limit int) ([]OutboxItem, error) {
	rows, err := s.db.Query(`SELECT batch_id, payload, attempts FROM outbox ORDER BY created_ms LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OutboxItem
	for rows.Next() {
		var it OutboxItem
		if err := rows.Scan(&it.BatchID, &it.Payload, &it.Attempts); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// OutboxItem is one staged batch.
type OutboxItem struct {
	BatchID  string
	Payload  []byte
	Attempts int
}

// Ack removes a batch after the server accepted it.
func (s *DB) Ack(batchID string) error {
	_, err := s.db.Exec(`DELETE FROM outbox WHERE batch_id = ?`, batchID)
	return err
}

// MarkAttempt records a failed push attempt.
func (s *DB) MarkAttempt(batchID string) error {
	_, err := s.db.Exec(`UPDATE outbox SET attempts = attempts + 1 WHERE batch_id = ?`, batchID)
	return err
}

// Stats reports state sizes for `doctor`.
func (s *DB) Stats() (cursors, pending int, err error) {
	err = s.db.QueryRow(`SELECT COUNT(*) FROM cursors`).Scan(&cursors)
	if err != nil {
		return 0, 0, fmt.Errorf("cursors: %w", err)
	}
	err = s.db.QueryRow(`SELECT COUNT(*) FROM outbox`).Scan(&pending)
	return cursors, pending, err
}
