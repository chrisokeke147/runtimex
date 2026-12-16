package persistence

import (
	"database/sql"
	"errors"
	"fmt"

	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/enforcement/credentials"
	"github.com/chrisokeke147/runtimex/internal/enforcement/pdp"
)

// ---------------------------------------------------------------------------
// Credential secret store
// ---------------------------------------------------------------------------

// SecretStore is the durable implementation of credentials.Store.
//
// It holds the downstream secrets RuntimeX brokers for enrolled tools. Storing
// them durably means enrollment survives a restart — without it, every restart
// silently drops RuntimeX back to advisory for every tool until re-enrolled.
type SecretStore struct{ db *sql.DB }

// SecretStore returns a durable credentials.Store over this database.
func (d *DB) SecretStore() *SecretStore { return &SecretStore{db: d.sql} }

var _ credentials.Store = (*SecretStore)(nil)

// Enroll stores a downstream secret for a tool, upgrading it to enforced.
func (s *SecretStore) Enroll(tenant principal.TenantID, toolName, secret string) error {
	if tenant == "" || toolName == "" {
		return fmt.Errorf("persistence: enroll requires tenant and tool")
	}
	if secret == "" {
		return fmt.Errorf("persistence: enroll requires a non-empty secret for %q", toolName)
	}
	_, err := s.db.Exec(`
INSERT INTO secrets (tenant, tool_name, secret) VALUES (?, ?, ?)
ON CONFLICT(tenant, tool_name) DO UPDATE SET secret=excluded.secret`,
		string(tenant), toolName, secret)
	if err != nil {
		return fmt.Errorf("persistence: cannot enroll secret: %w", err)
	}
	return nil
}

// Secret implements credentials.Store.
func (s *SecretStore) Secret(tenant principal.TenantID, toolName string) (string, error) {
	var secret string
	err := s.db.QueryRow(`SELECT secret FROM secrets WHERE tenant = ? AND tool_name = ?`,
		string(tenant), toolName).Scan(&secret)
	if errors.Is(err, sql.ErrNoRows) {
		return "", credentials.ErrNoSecret
	}
	if err != nil {
		return "", fmt.Errorf("persistence: cannot read secret: %w", err)
	}
	return secret, nil
}

// Enrolled implements credentials.Store.
func (s *SecretStore) Enrolled(tenant principal.TenantID, toolName string) bool {
	var one int
	err := s.db.QueryRow(`SELECT 1 FROM secrets WHERE tenant = ? AND tool_name = ?`,
		string(tenant), toolName).Scan(&one)
	return err == nil
}

// ---------------------------------------------------------------------------
// Approval store
// ---------------------------------------------------------------------------

// ApprovalStore is the durable implementation of pdp.ApprovalStore.
//
// Durability matters here in a specific, high-stakes way: an approval granted
// out of band moments before a restart must still be honoured afterwards, or a
// human's confirmation is silently lost and the action stalls or must be
// re-approved. Approvals are keyed on the parameter hash, so an approval only
// ever covers the exact payload it was granted for.
type ApprovalStore struct{ db *sql.DB }

// ApprovalStore returns a durable pdp.ApprovalStore over this database.
func (d *DB) ApprovalStore() *ApprovalStore { return &ApprovalStore{db: d.sql} }

var _ pdp.ApprovalStore = (*ApprovalStore)(nil)

// Approve records an approval against a tenant and a parameter hash.
func (a *ApprovalStore) Approve(tenant principal.TenantID, parametersHash string) error {
	_, err := a.db.Exec(`
INSERT INTO approvals (tenant, parameters_hash) VALUES (?, ?)
ON CONFLICT DO NOTHING`, string(tenant), parametersHash)
	if err != nil {
		return fmt.Errorf("persistence: cannot record approval: %w", err)
	}
	return nil
}

// Granted implements pdp.ApprovalStore.
//
// A storage error returns false: if RuntimeX cannot confirm an approval exists,
// it must behave as though none does. Treating an unreadable store as "approved"
// would turn a database blip into an authorization bypass.
func (a *ApprovalStore) Granted(tenant principal.TenantID, parametersHash string) bool {
	var one int
	err := a.db.QueryRow(`SELECT 1 FROM approvals WHERE tenant = ? AND parameters_hash = ?`,
		string(tenant), parametersHash).Scan(&one)
	return err == nil
}
