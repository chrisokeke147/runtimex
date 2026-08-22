package identity

import (
	"sync"

	"github.com/runtimex/runtimex/internal/core/principal"
)

// Backend is the storage behind a Directory.
//
// Pure storage: hashing, constant-time comparison, and the verified/unverified
// distinction all live in the Directory, so the identity-anchoring logic exists
// once regardless of where credentials are kept. Keys are stored and looked up
// by digest; a backend never sees raw key material.
type Backend interface {
	PutKey(k Key) error
	GetKey(digest string) (Key, bool, error)

	PutSubject(tenant principal.TenantID, s Subject) error
	GetSubject(tenant principal.TenantID, id principal.SubjectID) (Subject, bool, error)
}

// memoryBackend keeps the directory in maps, lost on restart.
type memoryBackend struct {
	mu       sync.RWMutex
	keys     map[string]Key
	subjects map[string]Subject
}

// NewMemoryBackend builds an empty in-memory backend.
func NewMemoryBackend() Backend {
	return &memoryBackend{
		keys:     make(map[string]Key),
		subjects: make(map[string]Subject),
	}
}

func subjectKey(t principal.TenantID, id principal.SubjectID) string {
	return string(t) + "\x00" + string(id)
}

func (b *memoryBackend) PutKey(k Key) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.keys[k.Digest] = k
	return nil
}

func (b *memoryBackend) GetKey(digest string) (Key, bool, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	k, ok := b.keys[digest]
	return k, ok, nil
}

func (b *memoryBackend) PutSubject(tenant principal.TenantID, s Subject) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.subjects[subjectKey(tenant, s.ID)] = s
	return nil
}

func (b *memoryBackend) GetSubject(tenant principal.TenantID, id principal.SubjectID) (Subject, bool, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	s, ok := b.subjects[subjectKey(tenant, id)]
	return s, ok, nil
}
