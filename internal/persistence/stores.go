package persistence

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/core/tool"
	"github.com/chrisokeke147/runtimex/internal/enforcement/identity"
	"github.com/chrisokeke147/runtimex/internal/enforcement/tools"
)

// ---------------------------------------------------------------------------
// Tool registry backend
// ---------------------------------------------------------------------------

// ToolBackend is the durable implementation of tools.Backend.
type ToolBackend struct{ db *sql.DB }

// ToolBackend returns a durable tools.Backend over this database.
func (d *DB) ToolBackend() *ToolBackend { return &ToolBackend{db: d.sql} }

var _ tools.Backend = (*ToolBackend)(nil)

func (b *ToolBackend) PutTool(tenant principal.TenantID, t tool.Tool) error {
	manifest, err := json.Marshal(t.Manifest)
	if err != nil {
		return fmt.Errorf("persistence: cannot encode manifest: %w", err)
	}
	// The status is stored in its own column so SetToolStatus is a cheap update
	// and so a durable store can be queried for quarantined tools without
	// decoding every manifest.
	_, err = b.db.Exec(`
INSERT INTO tools (tenant, name, id, source, status, manifest)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(tenant, name) DO UPDATE SET
    id=excluded.id, source=excluded.source, status=excluded.status, manifest=excluded.manifest`,
		string(tenant), t.Name, string(t.ID), t.Source, string(t.Status), string(manifest))
	if err != nil {
		return fmt.Errorf("persistence: cannot store tool: %w", err)
	}
	return nil
}

func (b *ToolBackend) GetTool(tenant principal.TenantID, name string) (tool.Tool, bool, error) {
	var id, source, status, manifest string
	err := b.db.QueryRow(`
SELECT id, source, status, manifest FROM tools WHERE tenant = ? AND name = ?`,
		string(tenant), name).Scan(&id, &source, &status, &manifest)
	if errors.Is(err, sql.ErrNoRows) {
		return tool.Tool{}, false, nil
	}
	if err != nil {
		return tool.Tool{}, false, fmt.Errorf("persistence: cannot read tool: %w", err)
	}
	var m tool.Manifest
	if err := json.Unmarshal([]byte(manifest), &m); err != nil {
		return tool.Tool{}, false, fmt.Errorf("persistence: cannot decode manifest: %w", err)
	}
	// Status comes from its own column, which is authoritative: SetToolStatus
	// updates the column, not the stored manifest JSON.
	return tool.Tool{
		ID: tool.ID(id), Name: name, Source: source,
		Status: tool.Status(status), Manifest: m,
	}, true, nil
}

func (b *ToolBackend) SetToolStatus(tenant principal.TenantID, name string, status tool.Status) error {
	res, err := b.db.Exec(`UPDATE tools SET status = ? WHERE tenant = ? AND name = ?`,
		string(status), string(tenant), name)
	if err != nil {
		return fmt.Errorf("persistence: cannot update status: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return tools.ErrToolNotFound
	}
	return nil
}

func (b *ToolBackend) PutGrant(g tools.Grant) error {
	_, err := b.db.Exec(`
INSERT INTO grants (tenant, agent_name, tool_name, operation) VALUES (?, ?, ?, ?)
ON CONFLICT DO NOTHING`,
		string(g.Tenant), g.AgentName, g.ToolName, g.Operation)
	if err != nil {
		return fmt.Errorf("persistence: cannot store grant: %w", err)
	}
	return nil
}

func (b *ToolBackend) DeleteGrant(g tools.Grant) error {
	_, err := b.db.Exec(`
DELETE FROM grants WHERE tenant = ? AND agent_name = ? AND tool_name = ? AND operation = ?`,
		string(g.Tenant), g.AgentName, g.ToolName, g.Operation)
	if err != nil {
		return fmt.Errorf("persistence: cannot delete grant: %w", err)
	}
	return nil
}

func (b *ToolBackend) HasGrant(g tools.Grant) (bool, error) {
	var one int
	err := b.db.QueryRow(`
SELECT 1 FROM grants WHERE tenant = ? AND agent_name = ? AND tool_name = ? AND operation = ?`,
		string(g.Tenant), g.AgentName, g.ToolName, g.Operation).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("persistence: cannot read grant: %w", err)
	}
	return true, nil
}

// ---------------------------------------------------------------------------
// Identity directory backend
// ---------------------------------------------------------------------------

// IdentityBackend is the durable implementation of identity.Backend.
type IdentityBackend struct{ db *sql.DB }

// IdentityBackend returns a durable identity.Backend over this database.
func (d *DB) IdentityBackend() *IdentityBackend { return &IdentityBackend{db: d.sql} }

var _ identity.Backend = (*IdentityBackend)(nil)

func (b *IdentityBackend) PutKey(k identity.Key) error {
	_, err := b.db.Exec(`
INSERT INTO api_keys (digest, class, tenant, agent_id, agent_name, agent_version)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(digest) DO UPDATE SET
    class=excluded.class, tenant=excluded.tenant, agent_id=excluded.agent_id,
    agent_name=excluded.agent_name, agent_version=excluded.agent_version`,
		k.Digest, string(k.Class), string(k.Tenant), string(k.AgentID), k.AgentName, k.AgentVersion)
	if err != nil {
		return fmt.Errorf("persistence: cannot store key: %w", err)
	}
	return nil
}

func (b *IdentityBackend) GetKey(digest string) (identity.Key, bool, error) {
	var class, tenant, agentID, agentName, agentVersion string
	err := b.db.QueryRow(`
SELECT class, tenant, agent_id, agent_name, agent_version FROM api_keys WHERE digest = ?`,
		digest).Scan(&class, &tenant, &agentID, &agentName, &agentVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.Key{}, false, nil
	}
	if err != nil {
		return identity.Key{}, false, fmt.Errorf("persistence: cannot read key: %w", err)
	}
	return identity.Key{
		Digest: digest, Class: identity.KeyClass(class), Tenant: principal.TenantID(tenant),
		AgentID: principal.AgentID(agentID), AgentName: agentName, AgentVersion: agentVersion,
	}, true, nil
}

func (b *IdentityBackend) PutSubject(tenant principal.TenantID, s identity.Subject) error {
	_, err := b.db.Exec(`
INSERT INTO subjects (tenant, id, type, role, contact) VALUES (?, ?, ?, ?, ?)
ON CONFLICT(tenant, id) DO UPDATE SET
    type=excluded.type, role=excluded.role, contact=excluded.contact`,
		string(tenant), string(s.ID), s.Type, s.Role, s.Contact)
	if err != nil {
		return fmt.Errorf("persistence: cannot store subject: %w", err)
	}
	return nil
}

func (b *IdentityBackend) SubjectsWithRole(tenant principal.TenantID, role string) ([]identity.Subject, error) {
	rows, err := b.db.Query(`SELECT id, type, role, contact FROM subjects
WHERE tenant = ? AND role = ? ORDER BY id`, string(tenant), role)
	if err != nil {
		return nil, fmt.Errorf("persistence: cannot list role members: %w", err)
	}
	defer rows.Close()
	var out []identity.Subject
	for rows.Next() {
		var s identity.Subject
		var id string
		if err := rows.Scan(&id, &s.Type, &s.Role, &s.Contact); err != nil {
			return nil, err
		}
		s.ID = principal.SubjectID(id)
		out = append(out, s)
	}
	return out, rows.Err()
}

func (b *IdentityBackend) GetSubject(tenant principal.TenantID, id principal.SubjectID) (identity.Subject, bool, error) {
	var typ, role, contact string
	err := b.db.QueryRow(`SELECT type, role, contact FROM subjects WHERE tenant = ? AND id = ?`,
		string(tenant), string(id)).Scan(&typ, &role, &contact)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.Subject{}, false, nil
	}
	if err != nil {
		return identity.Subject{}, false, fmt.Errorf("persistence: cannot read subject: %w", err)
	}
	return identity.Subject{ID: id, Type: typ, Role: role, Contact: contact}, true, nil
}
