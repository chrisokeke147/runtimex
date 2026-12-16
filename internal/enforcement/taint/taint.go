// Package taint remembers which sessions (and subjects) have read content
// flagged as a likely prompt injection.
//
// Detection happens when content is read (POST /v1/inspect), deterministically
// and optionally by an asynchronous semantic classifier. Authorization happens
// later, when the agent acts. This package is the bridge: a decision reads a
// stored flag — a map lookup, never a model call — so the synchronous
// authorization path stays deterministic and fast while still reflecting what
// the agent was exposed to.
//
// A taint can only ever make RuntimeX more careful: it marks the action as
// triggered by untrusted content, which arms the untrusted-content rules
// (typically approval for consequential actions). A spurious taint therefore
// costs friction, never a bypass — which is why a caller-supplied session or
// subject id is acceptable as the key, within the caller's own tenant.
package taint

import (
	"sort"
	"sync"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/principal"
)

// Finding is one flagged piece of content.
type Finding struct {
	Class  string    // e.g. "injection.instruction_override", "injection.semantic"
	Source string    // URI of the content, as the caller named it
	Origin string    // "deterministic" or "semantic"
	At     time.Time // when it was flagged
}

// Defaults.
const (
	DefaultTTL        = time.Hour
	MaxFindingsPerKey = 32
	DefaultMaxKeys    = 100_000
)

// Store is an in-memory, TTL-bounded taint store. It is per process: in a
// multi-instance deployment a taint recorded on one instance is not seen by
// another. internal/adapters/redistaint is the shared equivalent.
type Store struct {
	mu      sync.Mutex
	ttl     time.Duration
	maxKeys int
	now     func() time.Time
	entries map[string][]Finding
}

// Option customises a Store.
type Option func(*Store)

// WithTTL sets how long a taint lasts.
func WithTTL(d time.Duration) Option { return func(s *Store) { s.ttl = d } }

// WithClock overrides the clock (tests).
func WithClock(now func() time.Time) Option { return func(s *Store) { s.now = now } }

// WithMaxKeys bounds memory: beyond it, the oldest keys are evicted.
func WithMaxKeys(n int) Option { return func(s *Store) { s.maxKeys = n } }

// New builds a Store.
func New(opts ...Option) *Store {
	s := &Store{ttl: DefaultTTL, maxKeys: DefaultMaxKeys, now: time.Now, entries: map[string][]Finding{}}
	for _, o := range opts {
		o(s)
	}
	return s
}

func key(tenant principal.TenantID, kind, id string) string {
	return string(tenant) + "\x00" + kind + "\x00" + id
}

// Mark records a finding against a session and/or a subject in a tenant. Empty
// ids are skipped.
func (s *Store) Mark(tenant principal.TenantID, session, subject string, f Finding) {
	if tenant == "" || (session == "" && subject == "") {
		return
	}
	if f.At.IsZero() {
		f.At = s.now()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range []string{keyIf(tenant, "session", session), keyIf(tenant, "subject", subject)} {
		if k == "" {
			continue
		}
		fs := append(s.live(s.entries[k]), f)
		if len(fs) > MaxFindingsPerKey {
			fs = fs[len(fs)-MaxFindingsPerKey:]
		}
		s.entries[k] = fs
	}
	s.evictLocked()
}

func keyIf(tenant principal.TenantID, kind, id string) string {
	if id == "" {
		return ""
	}
	return key(tenant, kind, id)
}

// Tainted reports the distinct classes of unexpired findings for a session or
// subject in a tenant. It never crosses tenants.
func (s *Store) Tainted(tenant principal.TenantID, session, subject string) ([]string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	set := map[string]struct{}{}
	for _, k := range []string{keyIf(tenant, "session", session), keyIf(tenant, "subject", subject)} {
		if k == "" {
			continue
		}
		live := s.live(s.entries[k])
		if len(live) == 0 {
			delete(s.entries, k)
			continue
		}
		s.entries[k] = live
		for _, f := range live {
			set[f.Class] = struct{}{}
		}
	}
	if len(set) == 0 {
		return nil, false
	}
	out := make([]string, 0, len(set))
	for c := range set {
		out = append(out, c)
	}
	sort.Strings(out)
	return out, true
}

func (s *Store) live(fs []Finding) []Finding {
	cutoff := s.now().Add(-s.ttl)
	out := fs[:0:0]
	for _, f := range fs {
		if f.At.After(cutoff) {
			out = append(out, f)
		}
	}
	return out
}

// evictLocked drops expired entries and, if still over the bound, the keys
// whose newest finding is oldest.
func (s *Store) evictLocked() {
	if len(s.entries) <= s.maxKeys {
		return
	}
	type aged struct {
		k      string
		newest time.Time
	}
	var all []aged
	for k, fs := range s.entries {
		live := s.live(fs)
		if len(live) == 0 {
			delete(s.entries, k)
			continue
		}
		s.entries[k] = live
		all = append(all, aged{k, live[len(live)-1].At})
	}
	if len(all) <= s.maxKeys {
		return
	}
	sort.Slice(all, func(i, j int) bool { return all[i].newest.Before(all[j].newest) })
	for _, a := range all[:len(all)-s.maxKeys] {
		delete(s.entries, a.k)
	}
}
