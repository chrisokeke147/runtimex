// Package identity authenticates callers and resolves the principal.
//
// # Identity anchoring
//
// The caller presents an API key and, optionally, the identifier of the subject
// it is acting for. RuntimeX resolves that subject's attributes from its own
// directory. It never accepts a role, a tenant, or an agent name from the
// request body.
//
// This is the control that survives full agent compromise. An agent under
// prompt injection will assert whatever the attacker wants — that it is a
// driver, an administrator, a different tenant. None of those assertions reach
// a policy, because the only role a policy can see is the one RuntimeX looked
// up itself.
//
// When a subject cannot be resolved, the principal is marked
// AssertionSourceUnverified rather than rejected here. Whether an unverified
// principal may act is a policy question; this package's job is to report
// truthfully how the attributes were obtained.
//
// # Threats addressed
//
//   - Agent impersonation (OWASP ASI03): identity comes from an authenticated
//     key and a server-side lookup.
//   - Privilege escalation: a caller cannot name its own role or tenant.
//   - Cross-tenant access: the tenant is a property of the API key.
//
// API keys are stored and compared as SHA-256 digests, and comparison is
// constant time, so neither a store dump nor response timing reveals a key.
package identity

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strings"
	"sync"

	"github.com/runtimex/runtimex/internal/core/principal"
)

// ErrUnauthenticated reports that no valid credential was presented.
var ErrUnauthenticated = errors.New("identity: unauthenticated")

// KeyClass separates what a credential is allowed to do.
//
// A data-plane key may ask for decisions and nothing else. Policy and registry
// changes require a control-plane key, so an agent that leaks its key cannot
// rewrite the rules that constrain it.
type KeyClass string

const (
	KeyClassDataPlane    KeyClass = "data_plane"
	KeyClassControlPlane KeyClass = "control_plane"
)

// Key is a registered API credential.
type Key struct {
	Digest       string // hex SHA-256 of the key material
	Class        KeyClass
	Tenant       principal.TenantID
	AgentID      principal.AgentID
	AgentName    string
	AgentVersion string
}

// Subject is a directory entry: the attributes RuntimeX will vouch for.
type Subject struct {
	ID   principal.SubjectID
	Type string
	Role string
}

// Directory holds credentials and subject attributes.
//
// In a single-node data plane this is loaded from a signed bundle at startup.
// The control plane owns the durable copy.
type Directory struct {
	mu       sync.RWMutex
	keys     map[string]Key
	subjects map[string]Subject // tenant\x00subjectID
}

func NewDirectory() *Directory {
	return &Directory{
		keys:     make(map[string]Key),
		subjects: make(map[string]Subject),
	}
}

// HashKey derives the stored form of a key.
func HashKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// AddKey registers a credential by its raw value, storing only the digest.
func (d *Directory) AddKey(raw string, k Key) error {
	if strings.TrimSpace(raw) == "" {
		return errors.New("identity: key material is required")
	}
	if k.Tenant == "" || k.AgentName == "" || k.AgentVersion == "" {
		return errors.New("identity: key requires tenant, agent name and agent version")
	}
	if k.Class != KeyClassDataPlane && k.Class != KeyClassControlPlane {
		return errors.New("identity: unknown key class")
	}
	k.Digest = HashKey(raw)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.keys[k.Digest] = k
	return nil
}

// AddSubject records the attributes RuntimeX will vouch for.
func (d *Directory) AddSubject(tenant principal.TenantID, s Subject) error {
	if tenant == "" || s.ID == "" || s.Type == "" {
		return errors.New("identity: subject requires tenant, id and type")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.subjects[string(tenant)+"\x00"+string(s.ID)] = s
	return nil
}

// Authenticate resolves a raw API key to its registered credential.
//
// Lookup is by digest, and the digest is then re-compared in constant time.
// The map lookup alone would be enough to authenticate; the extra comparison
// keeps the code honest if the store is ever replaced by something whose
// lookup is not constant time.
func (d *Directory) Authenticate(raw string) (Key, error) {
	if raw == "" {
		return Key{}, ErrUnauthenticated
	}
	digest := HashKey(raw)

	d.mu.RLock()
	k, ok := d.keys[digest]
	d.mu.RUnlock()
	if !ok {
		return Key{}, ErrUnauthenticated
	}
	if subtle.ConstantTimeCompare([]byte(k.Digest), []byte(digest)) != 1 {
		return Key{}, ErrUnauthenticated
	}
	return k, nil
}

// Resolve builds a principal from an authenticated key and a claimed subject id.
//
// The subject id is the only thing taken from the caller, and it is treated as
// a lookup key, never as an assertion. If the directory has no entry, the
// principal is returned unverified: RuntimeX will not vouch for attributes it
// did not establish.
func (d *Directory) Resolve(k Key, subjectID string, session string) principal.Principal {
	p := principal.Principal{
		Tenant: k.Tenant,
		Agent: principal.Agent{
			ID:      k.AgentID,
			Name:    k.AgentName,
			Version: k.AgentVersion,
		},
		Session:         principal.SessionID(session),
		AssertionSource: principal.AssertionSourceRuntimeXVerified,
	}

	if subjectID == "" {
		// An autonomous agent. The agent's own identity is still verified, so
		// the principal remains RuntimeX-verified.
		return p
	}

	d.mu.RLock()
	s, ok := d.subjects[string(k.Tenant)+"\x00"+subjectID]
	d.mu.RUnlock()

	if !ok {
		// The caller named a subject RuntimeX cannot vouch for. The claim is
		// recorded for audit and explicitly marked untrusted, so no role-based
		// rule can be satisfied by it.
		p.Subject = &principal.Subject{ID: principal.SubjectID(subjectID), Type: "unknown"}
		p.AssertionSource = principal.AssertionSourceUnverified
		return p
	}

	p.Subject = &principal.Subject{ID: s.ID, Type: s.Type, Role: s.Role}
	return p
}
