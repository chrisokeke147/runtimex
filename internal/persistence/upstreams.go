package persistence

import (
	"database/sql"
	"errors"
	"fmt"

	"github.com/chrisokeke147/runtimex/internal/core/principal"
)

// UpstreamConfig is where an enrolled tool's authorized actions are sent. It is
// operator configuration, stored per tenant: two tenants may each have a tool
// named "wallet" that points at different providers.
//
// It holds no credential — the secret is enrolled separately and brokered per
// call — so this table is configuration, not a secret store.
type UpstreamConfig struct {
	URL               string
	AuthHeader        string
	AuthPrefix        string
	AllowInsecureHTTP bool
}

// UpstreamStore persists per-tenant tool endpoints.
type UpstreamStore struct{ db *sql.DB }

// UpstreamStore returns the upstream configuration store.
func (d *DB) UpstreamStore() *UpstreamStore { return &UpstreamStore{db: d.sql} }

// Put stores or replaces a tool's endpoint.
func (s *UpstreamStore) Put(tenant principal.TenantID, toolName string, c UpstreamConfig) error {
	insecure := 0
	if c.AllowInsecureHTTP {
		insecure = 1
	}
	_, err := s.db.Exec(`
INSERT INTO upstreams (tenant, tool_name, url, auth_header, auth_prefix, allow_insecure_http)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(tenant, tool_name) DO UPDATE SET
    url=excluded.url, auth_header=excluded.auth_header,
    auth_prefix=excluded.auth_prefix, allow_insecure_http=excluded.allow_insecure_http`,
		string(tenant), toolName, c.URL, c.AuthHeader, c.AuthPrefix, insecure)
	if err != nil {
		return fmt.Errorf("persistence: cannot store upstream: %w", err)
	}
	return nil
}

// Get loads a tool's endpoint. A missing row is ok=false with no error.
func (s *UpstreamStore) Get(tenant principal.TenantID, toolName string) (UpstreamConfig, bool, error) {
	var c UpstreamConfig
	var insecure int
	err := s.db.QueryRow(`
SELECT url, auth_header, auth_prefix, allow_insecure_http FROM upstreams
WHERE tenant = ? AND tool_name = ?`, string(tenant), toolName).
		Scan(&c.URL, &c.AuthHeader, &c.AuthPrefix, &insecure)
	if errors.Is(err, sql.ErrNoRows) {
		return UpstreamConfig{}, false, nil
	}
	if err != nil {
		return UpstreamConfig{}, false, fmt.Errorf("persistence: cannot read upstream: %w", err)
	}
	c.AllowInsecureHTTP = insecure == 1
	return c, true, nil
}
