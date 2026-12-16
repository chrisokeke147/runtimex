package credentials

import (
	"errors"
	"fmt"
	"sync"

	"github.com/chrisokeke147/runtimex/internal/core/principal"
)

// ErrNoSecret reports that RuntimeX holds no brokered credential for a tool.
//
// For an enrolled tool this is a configuration error worth surfacing loudly:
// the tool was meant to be enforced and cannot be. For an unenrolled tool it is
// expected, and the caller falls back to whatever ambient credential it holds —
// which is precisely the advisory case the security docs describe.
var ErrNoSecret = errors.New("credentials: no brokered secret for this tool")

// Store holds the downstream credentials RuntimeX brokers on an agent's behalf.
//
// The whole point of brokering is that the agent does not hold these. RuntimeX
// injects a scoped, short-lived credential only after an ALLOW, so a DENY
// leaves the agent with nothing to fall back on.
//
// P1 ships StaticStore, loaded at startup from a signed bundle exactly as the
// registry and directory are. Vault and cloud secret managers are later
// implementations of this same interface; because Secret is the only method,
// swapping them changes nothing above this line.
type Store interface {
	// Secret returns the downstream credential for a tool, or ErrNoSecret.
	Secret(tenant principal.TenantID, toolName string) (string, error)

	// Enrolled reports whether a tool is meant to be enforced by RuntimeX.
	//
	// This is what separates "advisory for a tool the customer left directly
	// credentialed" from "enforced for a tool whose secret we hold". It lets
	// the residual-risk statement stay honest per tool.
	Enrolled(tenant principal.TenantID, toolName string) bool
}

// StaticStore is an in-memory secret store.
//
// It is the real P1 implementation for a single-node data plane: secrets travel
// as part of a signed bundle, so the data plane holds them rather than querying
// a manager on the hot path. It never logs, prints, or exposes a secret through
// any accessor other than Secret.
type StaticStore struct {
	mu      sync.RWMutex
	secrets map[string]string // tenant\x00tool -> secret
}

// NewStaticStore builds an empty store.
func NewStaticStore() *StaticStore {
	return &StaticStore{secrets: make(map[string]string)}
}

func storeKey(t principal.TenantID, tool string) string {
	return string(t) + "\x00" + tool
}

// Enroll registers a downstream credential for a tool.
//
// Enrolling a tool is the act that upgrades it from advisory to enforced. The
// secret is held only here and only in memory.
func (s *StaticStore) Enroll(tenant principal.TenantID, toolName, secret string) error {
	if tenant == "" || toolName == "" {
		return fmt.Errorf("credentials: enroll requires tenant and tool")
	}
	if secret == "" {
		return fmt.Errorf("credentials: enroll requires a non-empty secret for tool %q", toolName)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.secrets[storeKey(tenant, toolName)] = secret
	return nil
}

// Secret implements Store.
func (s *StaticStore) Secret(tenant principal.TenantID, toolName string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.secrets[storeKey(tenant, toolName)]
	if !ok {
		return "", ErrNoSecret
	}
	return v, nil
}

// Enrolled implements Store.
func (s *StaticStore) Enrolled(tenant principal.TenantID, toolName string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.secrets[storeKey(tenant, toolName)]
	return ok
}
