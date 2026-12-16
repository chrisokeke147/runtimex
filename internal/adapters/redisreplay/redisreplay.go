// Package redisreplay is a shared, cross-instance replay cache.
//
// The in-process replay cache the PDP defaults to bounds nonce reuse to a single
// instance: two gateways behind a load balancer would each accept a replayed
// request once. This adapter moves the check into Redis, so a nonce used against
// one instance is seen by all of them.
//
// # The atomic check
//
// Single use rests on one atomic operation: SET key value NX EX ttl. If the key
// did not exist, Redis sets it and reports success — this is the first use. If it
// existed, Redis reports failure — this is a replay. There is no read-then-write
// window for two concurrent requests to slip through, which is exactly the race
// a distributed replay cache must not have.
//
// The key expires with the contract, so the cache cannot grow without bound: a
// nonce only needs to be remembered until the request that carried it could no
// longer be valid.
//
// # Failure posture
//
// The pdp.ReplayCache contract returns a bool, so a Redis error must resolve to
// "seen" or "not seen". This adapter defaults to **not seen** on error — an
// unreachable cache degrades replay protection rather than denying all traffic,
// because a replay is a lower-severity event than a full outage and the
// contract's short TTL still bounds the exposure. That default is a deliberate
// availability choice; FailClosed flips it for deployments that would rather
// stop than weaken replay protection. Either way OnError is invoked so the
// operator sees it.
package redisreplay

import (
	"context"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/redis/go-redis/v9"
)

// keyPrefix namespaces replay keys so the cache can share a Redis with other
// users without collision.
const keyPrefix = "rtx:nonce:"

// minTTL is the floor applied to a computed TTL. A nonce whose contract has all
// but expired is still worth remembering briefly, so a late duplicate in flight
// cannot slip through, and it guards against a non-positive TTL that Redis would
// reject.
const minTTL = 5 * time.Second

// Cache is a Redis-backed replay cache. It satisfies pdp.ReplayCache
// structurally; the PDP is wired to it through pdp.Options.Replay.
type Cache struct {
	client     redis.Cmdable
	now        func() time.Time
	failClosed bool
	onError    func(error)
}

// Option customises a Cache.
type Option func(*Cache)

// FailClosed makes a Redis error resolve to "seen", denying the action rather
// than weakening replay protection. Off by default.
func FailClosed() Option { return func(c *Cache) { c.failClosed = true } }

// OnError registers a callback for Redis errors, so an operator can alert on a
// degraded cache. The callback must not block.
func OnError(f func(error)) Option { return func(c *Cache) { c.onError = f } }

// WithClock overrides the clock, for tests.
func WithClock(now func() time.Time) Option { return func(c *Cache) { c.now = now } }

// New builds a Cache over a Redis client.
func New(client redis.Cmdable, opts ...Option) *Cache {
	c := &Cache{client: client, now: time.Now}
	for _, o := range opts {
		o(c)
	}
	return c
}

// Seen records the nonce and reports whether it had already been used.
//
// The signature matches pdp.ReplayCache. A first use returns false (proceed); a
// duplicate returns true (the PDP denies with NONCE_REPLAYED).
func (c *Cache) Seen(tenant principal.TenantID, nonce string, expiry time.Time) bool {
	ttl := expiry.Sub(c.now())
	if ttl < minTTL {
		ttl = minTTL
	}
	key := keyPrefix + string(tenant) + ":" + nonce

	// SET NX: set only if absent. ok==true means this call created the key, so
	// it is the first use.
	ok, err := c.client.SetNX(context.Background(), key, "1", ttl).Result()
	if err != nil {
		if c.onError != nil {
			c.onError(err)
		}
		// On error, report according to the configured posture.
		return c.failClosed
	}
	return !ok
}
