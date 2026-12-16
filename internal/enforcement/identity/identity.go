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

	"github.com/chrisokeke147/runtimex/internal/core/principal"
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

	// Contact is the out-of-band address an approval channel reaches this
	// subject at (for a messaging channel, an E.164 number). It is held here,
	// server-side, so an approval code always goes to an address RuntimeX
	// registered and never to one the request supplied — otherwise a
	// compromised agent could route the code to itself.
	//
	// It is deliberately NOT copied into the resolved principal: contact
	// details have no business in a decision or the evidence log, and keeping
	// them out means those records never carry personal data they do not need.
	// Format is validated by the channel that uses it, not here, so the
	// directory stays channel-agnostic.
	Contact string
}

// Directory holds credentials and subject attributes and runs identity
// resolution.
//
// Storage is delegated to a Backend; the Directory holds the security logic —
// digest hashing, constant-time comparison, and the verified/unverified
// distinction. The default backend is in-memory; a durable backend (see
// internal/persistence) is selected at wiring time without changing anything
// here.
type Directory struct {
	backend Backend
}

// NewDirectory builds a directory over an in-memory backend.
func NewDirectory() *Directory {
	return &Directory{backend: NewMemoryBackend()}
}

// NewDirectoryWithBackend builds a directory over a specific backend.
func NewDirectoryWithBackend(b Backend) *Directory {
	return &Directory{backend: b}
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
	return d.backend.PutKey(k)
}

// AddSubject records the attributes RuntimeX will vouch for.
func (d *Directory) AddSubject(tenant principal.TenantID, s Subject) error {
	if tenant == "" || s.ID == "" || s.Type == "" {
		return errors.New("identity: subject requires tenant, id and type")
	}
	return d.backend.PutSubject(tenant, s)
}

// Contact returns the out-of-band contact address RuntimeX holds for a subject.
//
// It fails closed: an unknown subject, an empty contact, and a storage error
// all return ok=false, so a channel that cannot confirm where to send a code
// sends nothing — and an approval that is never delivered is never granted.
func (d *Directory) Contact(tenant principal.TenantID, id principal.SubjectID) (string, bool) {
	if tenant == "" || id == "" {
		return "", false
	}
	s, ok, err := d.backend.GetSubject(tenant, id)
	if err != nil || !ok || strings.TrimSpace(s.Contact) == "" {
		return "", false
	}
	return strings.TrimSpace(s.Contact), true
}

// MaxRoster bounds how many members of a role an approval is sent to, so a
// broadly held role cannot turn one decision into a message storm.
const MaxRoster = 10

// RoleContacts returns the contacts of a tenant's subjects holding role,
// excluding the subject `exclude` — the one the action is for — so nobody
// approves their own request through a role they happen to hold (separation of
// duties). Members without a contact are skipped. The result is ordered by
// subject id and capped at MaxRoster.
//
// It fails closed: an empty role, a storage error, or a roster with no
// reachable member returns nothing, so no code is sent and the approval can
// never be granted.
func (d *Directory) RoleContacts(tenant principal.TenantID, role string, exclude principal.SubjectID) []string {
	if tenant == "" || strings.TrimSpace(role) == "" {
		return nil
	}
	members, err := d.backend.SubjectsWithRole(tenant, role)
	if err != nil {
		return nil
	}
	var out []string
	for _, m := range members {
		if m.ID == exclude || strings.TrimSpace(m.Contact) == "" {
			continue
		}
		out = append(out, strings.TrimSpace(m.Contact))
		if len(out) == MaxRoster {
			break
		}
	}
	return out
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

	k, ok, err := d.backend.GetKey(digest)
	if err != nil || !ok {
		// A storage error fails closed: an unreadable key store must not
		// authenticate anyone. The caller cannot distinguish this from an
		// unknown key, which is the correct amount of information to leak.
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

	s, ok, err := d.backend.GetSubject(k.Tenant, principal.SubjectID(subjectID))
	if err != nil || !ok {
		// The caller named a subject RuntimeX cannot vouch for — either it is
		// unknown or the store could not be read. Both fail closed to
		// unverified: RuntimeX will not vouch for attributes it did not
		// establish, so no role-based rule can be satisfied by this principal.
		p.Subject = &principal.Subject{ID: principal.SubjectID(subjectID), Type: "unknown"}
		p.AssertionSource = principal.AssertionSourceUnverified
		return p
	}

	p.Subject = &principal.Subject{ID: s.ID, Type: s.Type, Role: s.Role}
	return p
}
