package persistence

import (
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/enforcement/identity"
)

// This file holds the control-plane operations `runtimex admin` needs beyond
// what the engine's Backend interfaces expose: listing, removal, and an audit
// trail of every change. None of it is reachable from the data plane.
//
// Nothing listed here ever returns key material, a secret, or a full contact
// number: keys are identified by a digest prefix and contacts are masked.

// ---- listing ----------------------------------------------------------------

// KeyInfo describes a registered API key without revealing it.
type KeyInfo struct {
	DigestPrefix string // first 12 hex characters of the key's SHA-256 digest
	Class        identity.KeyClass
	Tenant       principal.TenantID
	AgentID      string
	AgentName    string
	AgentVersion string
}

// DigestPrefixLen is how much of a key digest is shown and accepted as an id.
const DigestPrefixLen = 12

// ListKeys lists keys, optionally for one tenant ("" lists all).
func (d *DB) ListKeys(tenant string) ([]KeyInfo, error) {
	rows, err := d.sql.Query(`
SELECT digest, class, tenant, agent_id, agent_name, agent_version FROM api_keys
WHERE (? = '' OR tenant = ?) ORDER BY tenant, agent_name, digest`, tenant, tenant)
	if err != nil {
		return nil, fmt.Errorf("persistence: cannot list keys: %w", err)
	}
	defer rows.Close()
	var out []KeyInfo
	for rows.Next() {
		var digest, class, ten string
		var k KeyInfo
		if err := rows.Scan(&digest, &class, &ten, &k.AgentID, &k.AgentName, &k.AgentVersion); err != nil {
			return nil, err
		}
		k.DigestPrefix = digest[:min(DigestPrefixLen, len(digest))]
		k.Class = identity.KeyClass(class)
		k.Tenant = principal.TenantID(ten)
		out = append(out, k)
	}
	return out, rows.Err()
}

// SubjectInfo describes a directory subject with its contact masked.
type SubjectInfo struct {
	Tenant        principal.TenantID
	ID            string
	Type          string
	Role          string
	ContactMasked string // e.g. "••••5678", or "" when none is registered
}

// MaskContact keeps only the last four characters of a contact, enough for an
// operator to recognise a number without the listing disclosing it.
func MaskContact(c string) string {
	c = strings.TrimSpace(c)
	if c == "" {
		return ""
	}
	if len(c) <= 4 {
		return "••••"
	}
	return "••••" + c[len(c)-4:]
}

// ListSubjects lists subjects, optionally for one tenant.
func (d *DB) ListSubjects(tenant string) ([]SubjectInfo, error) {
	rows, err := d.sql.Query(`
SELECT tenant, id, type, role, contact FROM subjects
WHERE (? = '' OR tenant = ?) ORDER BY tenant, id`, tenant, tenant)
	if err != nil {
		return nil, fmt.Errorf("persistence: cannot list subjects: %w", err)
	}
	defer rows.Close()
	var out []SubjectInfo
	for rows.Next() {
		var s SubjectInfo
		var ten, contact string
		if err := rows.Scan(&ten, &s.ID, &s.Type, &s.Role, &contact); err != nil {
			return nil, err
		}
		s.Tenant = principal.TenantID(ten)
		s.ContactMasked = MaskContact(contact)
		out = append(out, s)
	}
	return out, rows.Err()
}

// ToolInfo summarises a registered tool.
type ToolInfo struct {
	Tenant       principal.TenantID
	Name         string
	Status       string
	Enrolled     bool // a downstream secret is held for it
	UpstreamURL  string
	GrantedTo    []string // "agent:operation"
	DigestPrefix string
}

// ListTools lists tools with their enrollment, endpoint and grants.
func (d *DB) ListTools(tenant string) ([]ToolInfo, error) {
	rows, err := d.sql.Query(`
SELECT t.tenant, t.name, t.status,
       EXISTS(SELECT 1 FROM secrets s WHERE s.tenant = t.tenant AND s.tool_name = t.name),
       COALESCE((SELECT u.url FROM upstreams u WHERE u.tenant = t.tenant AND u.tool_name = t.name), '')
FROM tools t WHERE (? = '' OR t.tenant = ?) ORDER BY t.tenant, t.name`, tenant, tenant)
	if err != nil {
		return nil, fmt.Errorf("persistence: cannot list tools: %w", err)
	}
	var out []ToolInfo
	for rows.Next() {
		var ti ToolInfo
		var ten string
		if err := rows.Scan(&ten, &ti.Name, &ti.Status, &ti.Enrolled, &ti.UpstreamURL); err != nil {
			rows.Close()
			return nil, err
		}
		ti.Tenant = principal.TenantID(ten)
		out = append(out, ti)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	for i := range out {
		g, err := d.sql.Query(`SELECT agent_name, operation FROM grants
WHERE tenant = ? AND tool_name = ? ORDER BY agent_name, operation`, string(out[i].Tenant), out[i].Name)
		if err != nil {
			return nil, fmt.Errorf("persistence: cannot list grants: %w", err)
		}
		for g.Next() {
			var a, op string
			if err := g.Scan(&a, &op); err != nil {
				g.Close()
				return nil, err
			}
			out[i].GrantedTo = append(out[i].GrantedTo, a+":"+op)
		}
		g.Close()
		if t, ok, err := d.ToolBackend().GetTool(out[i].Tenant, out[i].Name); err == nil && ok {
			out[i].DigestPrefix = t.Manifest.Digest[:min(DigestPrefixLen, len(t.Manifest.Digest))]
		}
	}
	return out, nil
}

// ---- removal ----------------------------------------------------------------

// ErrNotFound reports that the thing to remove does not exist.
var ErrNotFound = errors.New("persistence: not found")

// ErrAmbiguous reports that a digest prefix matched more than one key.
var ErrAmbiguous = errors.New("persistence: prefix matches more than one key")

// FindKey resolves a digest prefix (at least 8 hex characters) to exactly one
// key. Requiring a unique match means a revocation can never hit the wrong key.
func (d *DB) FindKey(prefix string) (identity.Key, error) {
	prefix = strings.ToLower(strings.TrimSpace(prefix))
	if len(prefix) < 8 {
		return identity.Key{}, errors.New("persistence: a key digest prefix needs at least 8 characters")
	}
	if strings.ContainsAny(prefix, "%_") {
		return identity.Key{}, errors.New("persistence: invalid digest prefix")
	}
	rows, err := d.sql.Query(`SELECT digest FROM api_keys WHERE digest LIKE ? LIMIT 2`, prefix+"%")
	if err != nil {
		return identity.Key{}, fmt.Errorf("persistence: cannot look up key: %w", err)
	}
	var digests []string
	for rows.Next() {
		var dg string
		if err := rows.Scan(&dg); err != nil {
			rows.Close()
			return identity.Key{}, err
		}
		digests = append(digests, dg)
	}
	rows.Close()
	switch len(digests) {
	case 0:
		return identity.Key{}, ErrNotFound
	case 1:
		k, ok, err := d.IdentityBackend().GetKey(digests[0])
		if err != nil {
			return identity.Key{}, err
		}
		if !ok {
			return identity.Key{}, ErrNotFound
		}
		return k, nil
	default:
		return identity.Key{}, ErrAmbiguous
	}
}

// RevokeKey deletes a key by its full digest. The next request presenting it is
// unauthenticated: the gateway reads keys from storage on every request.
func (d *DB) RevokeKey(digest string) error {
	return d.deleteOne(`DELETE FROM api_keys WHERE digest = ?`, digest)
}

// DeleteSubject removes a subject. Requests naming it afterwards resolve as
// unverified, so no role-based rule can be satisfied for it.
func (d *DB) DeleteSubject(tenant principal.TenantID, id string) error {
	return d.deleteOne(`DELETE FROM subjects WHERE tenant = ? AND id = ?`, string(tenant), id)
}

// UnenrollSecret removes a tool's downstream secret, returning the tool to
// advisory: /v1/execute then refuses it.
func (d *DB) UnenrollSecret(tenant principal.TenantID, toolName string) error {
	return d.deleteOne(`DELETE FROM secrets WHERE tenant = ? AND tool_name = ?`, string(tenant), toolName)
}

// DeleteUpstream removes a tool's execution endpoint.
func (d *DB) DeleteUpstream(tenant principal.TenantID, toolName string) error {
	return d.deleteOne(`DELETE FROM upstreams WHERE tenant = ? AND tool_name = ?`, string(tenant), toolName)
}

func (d *DB) deleteOne(stmt string, args ...any) error {
	res, err := d.sql.Exec(stmt, args...)
	if err != nil {
		return fmt.Errorf("persistence: cannot delete: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- admin audit trail --------------------------------------------------------

// AuditEntry is one recorded control-plane change.
type AuditEntry struct {
	Seq      int64
	At       time.Time
	Actor    string
	Action   string
	Tenant   string
	Target   string
	PrevHash string
	Hash     string
}

// AppendAudit records a control-plane change, chained to the previous entry by
// hash so an edited, reordered or deleted entry is detectable by VerifyAudit.
//
// Target must never carry a secret or key material; callers pass identifiers
// (a digest prefix, a tool name, a masked contact).
//
// Honest limit: whoever can write this database can rewrite the whole chain
// consistently, exactly as with an unanchored evidence log. The chain makes
// casual or partial tampering evident; it is not a substitute for restricting
// who can reach the database file.
func (d *DB) AppendAudit(actor, action, tenant, target string) error {
	tx, err := d.sql.Begin()
	if err != nil {
		return fmt.Errorf("persistence: cannot begin audit append: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var seq int64
	var prev string
	err = tx.QueryRow(`SELECT seq, hash FROM admin_audit ORDER BY seq DESC LIMIT 1`).Scan(&seq, &prev)
	if errors.Is(err, sql.ErrNoRows) {
		seq, prev = 0, ""
	} else if err != nil {
		return fmt.Errorf("persistence: cannot read audit head: %w", err)
	}
	e := AuditEntry{Seq: seq + 1, At: time.Now().UTC(), Actor: actor, Action: action,
		Tenant: tenant, Target: target, PrevHash: prev}
	e.Hash = auditHash(e)
	if _, err := tx.Exec(`
INSERT INTO admin_audit (seq, at_ns, actor, action, tenant, target, prev_hash, hash)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		e.Seq, e.At.UnixNano(), e.Actor, e.Action, e.Tenant, e.Target, e.PrevHash, e.Hash); err != nil {
		return fmt.Errorf("persistence: cannot append audit entry: %w", err)
	}
	return tx.Commit()
}

// ListAudit returns audit entries in order, optionally for one tenant.
func (d *DB) ListAudit(tenant string) ([]AuditEntry, error) {
	rows, err := d.sql.Query(`
SELECT seq, at_ns, actor, action, tenant, target, prev_hash, hash FROM admin_audit
WHERE (? = '' OR tenant = ?) ORDER BY seq`, tenant, tenant)
	if err != nil {
		return nil, fmt.Errorf("persistence: cannot read audit: %w", err)
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var ns int64
		if err := rows.Scan(&e.Seq, &ns, &e.Actor, &e.Action, &e.Tenant, &e.Target, &e.PrevHash, &e.Hash); err != nil {
			return nil, err
		}
		e.At = time.Unix(0, ns).UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

// VerifyAudit recomputes the whole chain and reports the first break.
func (d *DB) VerifyAudit() (int, error) {
	all, err := d.ListAudit("")
	if err != nil {
		return 0, err
	}
	prev := ""
	for i, e := range all {
		if e.Seq != int64(i+1) {
			return i, fmt.Errorf("persistence: audit sequence gap at %d (found %d)", i+1, e.Seq)
		}
		if e.PrevHash != prev {
			return i, fmt.Errorf("persistence: audit entry %d does not link to its predecessor", e.Seq)
		}
		if auditHash(e) != e.Hash {
			return i, fmt.Errorf("persistence: audit entry %d was altered", e.Seq)
		}
		prev = e.Hash
	}
	return len(all), nil
}

func auditHash(e AuditEntry) string {
	h := sha256.New()
	h.Write([]byte("rtx-admin-audit-v1\n"))
	var n [8]byte
	put := func(s string) {
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}
	seq := uint64(0)
	if e.Seq > 0 {
		seq = uint64(e.Seq)
	}
	binary.BigEndian.PutUint64(n[:], seq)
	h.Write(n[:])
	put(e.At.UTC().Format(time.RFC3339Nano))
	put(e.Actor)
	put(e.Action)
	put(e.Tenant)
	put(e.Target)
	put(e.PrevHash)
	return hex.EncodeToString(h.Sum(nil))
}
