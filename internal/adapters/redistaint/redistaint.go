// Package redistaint is a shared, cross-instance session-taint store.
//
// The in-process taint store (internal/enforcement/taint) remembers flagged
// content per gateway process: behind a load balancer, content inspected on one
// instance would not make decisions on another instance stricter. This adapter
// keeps the same contract — Mark and Tainted — in Redis, so every instance sees
// every taint.
//
// # Layout
//
// Each (tenant, session|subject) key is a sorted set. A member is one finding
// (class, origin, source) encoded as JSON; its score is when it was flagged, in
// Unix milliseconds. Re-flagging the same finding refreshes its time rather
// than adding a duplicate. Mark trims expired members and caps the set at
// taint.MaxFindingsPerKey, and the key itself expires with the TTL, so the store
// cannot grow without bound. Tainted reads only members newer than the TTL.
//
// # Failure posture
//
// A taint can only ever make RuntimeX more careful, so this store fails closed
// by default: if Redis cannot be read, Tainted reports the session as tainted
// (class "taint.store_unavailable"). The effect is that consequential actions in
// sensitive tools need approval until the store is reachable again — friction,
// not an outage, and never a silent loss of a recorded injection. FailOpen flips
// this for deployments that prefer availability. Either way OnError is invoked.
// A failed Mark cannot be recovered and is reported through OnError.
package redistaint

import (
	"context"
	"encoding/json"
	"sort"
	"strconv"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/enforcement/taint"
	"github.com/redis/go-redis/v9"
)

// keyPrefix namespaces taint keys in a shared Redis.
const keyPrefix = "rtx:taint:"

// ClassUnavailable is reported by Tainted when the store cannot be read and the
// store fails closed.
const ClassUnavailable = "taint.store_unavailable"

// opTimeout bounds each Redis round trip; Tainted sits on the decision path.
const opTimeout = 2 * time.Second

// Store is a Redis-backed taint store. It satisfies pdp.SessionTaint,
// gateway.TaintMarker and semantic.Marker structurally.
type Store struct {
	client   redis.Cmdable
	ttl      time.Duration
	now      func() time.Time
	failOpen bool
	onError  func(error)
}

// Option customises a Store.
type Option func(*Store)

// WithTTL sets how long a taint lasts (default taint.DefaultTTL).
func WithTTL(d time.Duration) Option { return func(s *Store) { s.ttl = d } }

// WithClock overrides the clock, for tests.
func WithClock(now func() time.Time) Option { return func(s *Store) { s.now = now } }

// FailOpen makes an unreadable store report "not tainted". Off by default.
func FailOpen() Option { return func(s *Store) { s.failOpen = true } }

// OnError registers a callback for Redis errors. It must not block.
func OnError(f func(error)) Option { return func(s *Store) { s.onError = f } }

// New builds a Store over a Redis client.
func New(client redis.Cmdable, opts ...Option) *Store {
	s := &Store{client: client, ttl: taint.DefaultTTL, now: time.Now}
	for _, o := range opts {
		o(s)
	}
	return s
}

// member is the stored form of a finding; its time is the sorted-set score.
type member struct {
	Class  string `json:"c"`
	Origin string `json:"o,omitempty"`
	Source string `json:"s,omitempty"`
}

// key builds a Redis key. Each part is length-prefixed so no choice of tenant,
// kind or id can collide with another.
func key(tenant principal.TenantID, kind, id string) string {
	t := string(tenant)
	return keyPrefix + strconv.Itoa(len(t)) + ":" + t + ":" + kind + ":" + strconv.Itoa(len(id)) + ":" + id
}

func keys(tenant principal.TenantID, session, subject string) []string {
	var ks []string
	if session != "" {
		ks = append(ks, key(tenant, "session", session))
	}
	if subject != "" {
		ks = append(ks, key(tenant, "subject", subject))
	}
	return ks
}

func (s *Store) report(err error) {
	if s.onError != nil {
		s.onError(err)
	}
}

// Mark records a finding against a session and/or a subject in a tenant. Empty
// ids are skipped.
func (s *Store) Mark(tenant principal.TenantID, session, subject string, f taint.Finding) {
	if tenant == "" || (session == "" && subject == "") || f.Class == "" {
		return
	}
	if f.At.IsZero() {
		f.At = s.now()
	}
	raw, err := json.Marshal(member{Class: f.Class, Origin: f.Origin, Source: f.Source})
	if err != nil {
		s.report(err)
		return
	}
	cutoff := s.now().Add(-s.ttl).UnixMilli()
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	_, err = s.client.TxPipelined(ctx, func(p redis.Pipeliner) error {
		for _, k := range keys(tenant, session, subject) {
			p.ZAdd(ctx, k, redis.Z{Score: float64(f.At.UnixMilli()), Member: string(raw)})
			p.ZRemRangeByScore(ctx, k, "-inf", strconv.FormatInt(cutoff, 10))
			// Keep only the newest MaxFindingsPerKey members.
			p.ZRemRangeByRank(ctx, k, 0, int64(-taint.MaxFindingsPerKey-1))
			p.PExpire(ctx, k, s.ttl)
		}
		return nil
	})
	if err != nil {
		s.report(err)
	}
}

// Tainted reports the distinct classes of unexpired findings for a session or
// subject in a tenant. It never crosses tenants.
func (s *Store) Tainted(tenant principal.TenantID, session, subject string) ([]string, bool) {
	ks := keys(tenant, session, subject)
	if tenant == "" || len(ks) == 0 {
		return nil, false
	}
	// Exclusive lower bound: a finding exactly at the cutoff has expired, as in
	// the in-process store.
	min := "(" + strconv.FormatInt(s.now().Add(-s.ttl).UnixMilli(), 10)
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	cmds := make([]*redis.StringSliceCmd, 0, len(ks))
	_, err := s.client.Pipelined(ctx, func(p redis.Pipeliner) error {
		for _, k := range ks {
			cmds = append(cmds, p.ZRangeByScore(ctx, k, &redis.ZRangeBy{Min: min, Max: "+inf"}))
		}
		return nil
	})
	if err != nil {
		s.report(err)
		if s.failOpen {
			return nil, false
		}
		return []string{ClassUnavailable}, true
	}
	set := map[string]struct{}{}
	for _, c := range cmds {
		for _, raw := range c.Val() {
			var m member
			if json.Unmarshal([]byte(raw), &m) != nil || m.Class == "" {
				continue
			}
			set[m.Class] = struct{}{}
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
