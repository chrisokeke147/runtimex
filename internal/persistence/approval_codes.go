package persistence

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ApprovalCodeStore is a durable store for the state behind delivered approval
// codes. It satisfies the WhatsApp adapter's CodeStore structurally — it uses
// only primitive types — so this package never imports an adapter.
//
// What it holds is a keyed MAC of each code, never the code: the MAC key lives
// only in the RuntimeX process, so a copy of this table does not let anyone
// recover or forge a code. It does hold the number each code went to, which is
// personal data and is deleted as soon as the code is consumed or expires.
//
// Every state change is a single SQL statement, so single use holds at the
// database level: when two replies race, exactly one DELETE removes the row and
// only that caller is told it consumed the code.
type ApprovalCodeStore struct{ db *sql.DB }

// ApprovalCodeStore returns the durable code store over this database.
func (d *DB) ApprovalCodeStore() *ApprovalCodeStore { return &ApprovalCodeStore{db: d.sql} }

// ErrNoCode reports that no code is stored for a request.
var ErrNoCode = errors.New("persistence: no approval code for request")

// Put stores a code MAC and points number at the request.
func (s *ApprovalCodeStore) Put(requestID, mac, number string, expiresAt time.Time) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("persistence: cannot begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`
INSERT INTO approval_codes (request_id, code_mac, number, expires_at_ns, attempts)
VALUES (?, ?, ?, ?, 0)
ON CONFLICT(request_id) DO UPDATE SET
    code_mac=excluded.code_mac, number=excluded.number,
    expires_at_ns=excluded.expires_at_ns, attempts=0`,
		requestID, mac, number, expiresAt.UTC().UnixNano()); err != nil {
		return fmt.Errorf("persistence: cannot store approval code: %w", err)
	}
	if _, err := tx.Exec(`
INSERT INTO approval_code_numbers (number, request_id) VALUES (?, ?)
ON CONFLICT(number) DO UPDATE SET request_id=excluded.request_id`,
		number, requestID); err != nil {
		return fmt.Errorf("persistence: cannot index approval code: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("persistence: cannot commit approval code: %w", err)
	}
	return nil
}

// Get loads a stored code MAC. A missing row is ok=false with no error.
func (s *ApprovalCodeStore) Get(requestID string) (string, string, time.Time, bool, error) {
	var mac, number string
	var expiresNS int64
	err := s.db.QueryRow(`SELECT code_mac, number, expires_at_ns FROM approval_codes WHERE request_id = ?`,
		requestID).Scan(&mac, &number, &expiresNS)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", time.Time{}, false, nil
	}
	if err != nil {
		return "", "", time.Time{}, false, fmt.Errorf("persistence: cannot read approval code: %w", err)
	}
	return mac, number, time.Unix(0, expiresNS).UTC(), true, nil
}

// RequestFor returns the latest request delivered to number.
func (s *ApprovalCodeStore) RequestFor(number string) (string, bool, error) {
	var id string
	err := s.db.QueryRow(`SELECT request_id FROM approval_code_numbers WHERE number = ?`, number).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("persistence: cannot read approval code index: %w", err)
	}
	return id, true, nil
}

// Fail increments the wrong-attempt count and returns it. A missing code is an
// error, which the channel treats as "destroy and deny".
func (s *ApprovalCodeStore) Fail(requestID string) (int, error) {
	var n int
	err := s.db.QueryRow(`
UPDATE approval_codes SET attempts = attempts + 1 WHERE request_id = ? RETURNING attempts`,
		requestID).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNoCode
	}
	if err != nil {
		return 0, fmt.Errorf("persistence: cannot record failed attempt: %w", err)
	}
	return n, nil
}

// Consume deletes the code and reports whether this call removed it. The number
// index is cleared only where it still points at this request, so consuming an
// older, superseded request never unlinks a newer one.
func (s *ApprovalCodeStore) Consume(requestID string) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM approval_codes WHERE request_id = ?`, requestID)
	if err != nil {
		return false, fmt.Errorf("persistence: cannot consume approval code: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("persistence: cannot confirm consumption: %w", err)
	}
	if _, err := s.db.Exec(`DELETE FROM approval_code_numbers WHERE request_id = ?`, requestID); err != nil {
		// The code itself is gone, which is what single use depends on; a
		// dangling index entry only makes a later reply miss (fail closed).
		return n == 1, fmt.Errorf("persistence: cannot clear approval code index: %w", err)
	}
	return n == 1, nil
}

// DeleteExpired removes codes (and their index entries) that expired at or
// before now, so numbers are not retained past their usefulness. Housekeeping:
// an expired code already cannot authorize.
func (s *ApprovalCodeStore) DeleteExpired(now time.Time) (int64, error) {
	cut := now.UTC().UnixNano()
	if _, err := s.db.Exec(`
DELETE FROM approval_code_numbers WHERE request_id IN
    (SELECT request_id FROM approval_codes WHERE expires_at_ns <= ?)`, cut); err != nil {
		return 0, fmt.Errorf("persistence: cannot prune approval code index: %w", err)
	}
	res, err := s.db.Exec(`DELETE FROM approval_codes WHERE expires_at_ns <= ?`, cut)
	if err != nil {
		return 0, fmt.Errorf("persistence: cannot prune approval codes: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}
