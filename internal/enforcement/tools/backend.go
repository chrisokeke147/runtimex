package tools

import (
	"sync"

	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/core/tool"
)

// Backend is the storage behind a Registry.
//
// It is pure storage: no validation, no digest pinning, no resolution gates —
// all of that lives in the Registry so the security logic exists in exactly one
// place regardless of where the bytes are kept. That separation is what lets an
// in-memory backend and a SQL backend share identical enforcement behaviour.
//
// Every method is tenant-scoped. A backend that ignored the tenant argument
// would be a cross-tenant defect, so the isolation tests exercise a backend
// directly rather than only through the Registry.
type Backend interface {
	PutTool(tenant principal.TenantID, t tool.Tool) error
	GetTool(tenant principal.TenantID, name string) (tool.Tool, bool, error)
	SetToolStatus(tenant principal.TenantID, name string, status tool.Status) error

	PutGrant(g Grant) error
	DeleteGrant(g Grant) error
	HasGrant(g Grant) (bool, error)
}

// memoryBackend is the default backend: state in maps, lost on restart.
//
// It is the correct choice for tests and for a stateless data plane that loads
// its registry from a signed bundle at startup. Durability is a separate
// backend (see internal/persistence), selected at wiring time.
type memoryBackend struct {
	mu     sync.RWMutex
	tools  map[string]tool.Tool
	grants map[string]struct{}
}

// NewMemoryBackend builds an empty in-memory backend.
func NewMemoryBackend() Backend {
	return &memoryBackend{
		tools:  make(map[string]tool.Tool),
		grants: make(map[string]struct{}),
	}
}

func (b *memoryBackend) PutTool(tenant principal.TenantID, t tool.Tool) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tools[toolKey(tenant, t.Name)] = t
	return nil
}

func (b *memoryBackend) GetTool(tenant principal.TenantID, name string) (tool.Tool, bool, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	t, ok := b.tools[toolKey(tenant, name)]
	return t, ok, nil
}

func (b *memoryBackend) SetToolStatus(tenant principal.TenantID, name string, status tool.Status) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	t, ok := b.tools[toolKey(tenant, name)]
	if !ok {
		return ErrToolNotFound
	}
	t.Status = status
	b.tools[toolKey(tenant, name)] = t
	return nil
}

func (b *memoryBackend) PutGrant(g Grant) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.grants[g.key()] = struct{}{}
	return nil
}

func (b *memoryBackend) DeleteGrant(g Grant) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.grants, g.key())
	return nil
}

func (b *memoryBackend) HasGrant(g Grant) (bool, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	_, ok := b.grants[g.key()]
	return ok, nil
}
