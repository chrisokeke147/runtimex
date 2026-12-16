package persistence

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/enforcement/approvals"
)

// PendingApprovalStore is the durable implementation of approvals.PendingStore.
//
// Without it, an approval that is in flight when RuntimeX restarts is lost. That
// is the *safe* direction — a forgotten request never records an approval, so
// the action stays blocked — but it means a legitimate approver's reply after a
// restart resolves nothing, and the human has to start over. Persisting pending
// requests closes that operational gap while keeping the same fail-closed
// posture: the store never invents a request that was not written.
type PendingApprovalStore struct{ db *sql.DB }

// PendingApprovalStore returns a durable approvals.PendingStore over this DB.
func (d *DB) PendingApprovalStore() *PendingApprovalStore {
	return &PendingApprovalStore{db: d.sql}
}

var _ approvals.PendingStore = (*PendingApprovalStore)(nil)

// Put writes a pending request, replacing any existing row with the same id.
func (s *PendingApprovalStore) Put(r approvals.Request) error {
	approvers, err := json.Marshal(r.Approvers)
	if err != nil {
		return fmt.Errorf("persistence: cannot encode approvers: %w", err)
	}
	_, err = s.db.Exec(`
INSERT INTO pending_approvals (id, tenant, parameters_hash, channel, approvers, summary, subject, expires_at_ns)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
    tenant=excluded.tenant, parameters_hash=excluded.parameters_hash,
    channel=excluded.channel, approvers=excluded.approvers,
    summary=excluded.summary, subject=excluded.subject,
    expires_at_ns=excluded.expires_at_ns`,
		r.ID, string(r.Tenant), r.ParametersHash, r.Channel, string(approvers),
		r.Summary, string(r.Subject), r.ExpiresAt.UTC().UnixNano())
	if err != nil {
		return fmt.Errorf("persistence: cannot store pending approval: %w", err)
	}
	return nil
}

// Get loads a pending request by id. A missing row returns ok=false with no
// error; only an actual storage or decode failure is an error, so the Manager
// can distinguish "not pending" from "could not read".
func (s *PendingApprovalStore) Get(id string) (approvals.Request, bool, error) {
	var (
		tenant, phash, channel, approvers, summary, subject string
		expiresNS                                           int64
	)
	err := s.db.QueryRow(`
SELECT tenant, parameters_hash, channel, approvers, summary, subject, expires_at_ns
FROM pending_approvals WHERE id = ?`, id).
		Scan(&tenant, &phash, &channel, &approvers, &summary, &subject, &expiresNS)
	if errors.Is(err, sql.ErrNoRows) {
		return approvals.Request{}, false, nil
	}
	if err != nil {
		return approvals.Request{}, false, fmt.Errorf("persistence: cannot read pending approval: %w", err)
	}

	var approverList []string
	if err := json.Unmarshal([]byte(approvers), &approverList); err != nil {
		return approvals.Request{}, false, fmt.Errorf("persistence: cannot decode approvers: %w", err)
	}

	return approvals.Request{
		ID:             id,
		Tenant:         principal.TenantID(tenant),
		ParametersHash: phash,
		Channel:        channel,
		Approvers:      approverList,
		Summary:        summary,
		Subject:        principal.SubjectID(subject),
		ExpiresAt:      time.Unix(0, expiresNS).UTC(),
	}, true, nil
}

// Delete removes a pending request. Deleting a row that is not there is not an
// error: Respond deletes on resolution, and a double-delete must be harmless.
func (s *PendingApprovalStore) Delete(id string) error {
	if _, err := s.db.Exec(`DELETE FROM pending_approvals WHERE id = ?`, id); err != nil {
		return fmt.Errorf("persistence: cannot delete pending approval: %w", err)
	}
	return nil
}

// DeleteExpired removes pending requests whose expiry is at or before now. It is
// housekeeping, not a security control — an expired request already records no
// approval — so a deployment can call it on a timer to keep the table from
// growing without bound. It returns the number of rows removed.
func (s *PendingApprovalStore) DeleteExpired(now time.Time) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM pending_approvals WHERE expires_at_ns <= ?`,
		now.UTC().UnixNano())
	if err != nil {
		return 0, fmt.Errorf("persistence: cannot prune expired approvals: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}
