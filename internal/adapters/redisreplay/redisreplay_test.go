package redisreplay_test

import (
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/chrisokeke147/runtimex/internal/adapters/redisreplay"
	"github.com/redis/go-redis/v9"
)

func newCache(t *testing.T, opts ...redisreplay.Option) (*redisreplay.Cache, *miniredis.Miniredis) {
	t.Helper()
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("miniredis: %v", err)
	}
	t.Cleanup(mr.Close)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	return redisreplay.New(client, opts...), mr
}

// The core property: a nonce is accepted once and rejected on every reuse.
func TestFirstUseAcceptedReplayRejected(t *testing.T) {
	c, _ := newCache(t)
	expiry := time.Now().Add(time.Minute)

	if c.Seen("ten_a", "nonce-1", expiry) {
		t.Fatal("first use of a nonce was reported as seen")
	}
	if !c.Seen("ten_a", "nonce-1", expiry) {
		t.Error("replay of a nonce was not detected")
	}
	if !c.Seen("ten_a", "nonce-1", expiry) {
		t.Error("second replay was not detected")
	}
}

// The nonce namespace is tenant-scoped: the same nonce value in two tenants is
// two independent nonces.
func TestNonceIsTenantScoped(t *testing.T) {
	c, _ := newCache(t)
	expiry := time.Now().Add(time.Minute)

	if c.Seen("ten_a", "shared-nonce", expiry) {
		t.Fatal("first use in tenant A reported as seen")
	}
	if c.Seen("ten_b", "shared-nonce", expiry) {
		t.Error("the same nonce in tenant B was treated as a replay")
	}
}

// Two instances sharing one Redis see each other's nonces — the whole point of
// moving the cache out of process.
func TestSharedAcrossInstances(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer mr.Close()

	newInstance := func() *redisreplay.Cache {
		client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
		t.Cleanup(func() { _ = client.Close() })
		return redisreplay.New(client)
	}
	a, b := newInstance(), newInstance()
	expiry := time.Now().Add(time.Minute)

	if a.Seen("ten", "n", expiry) {
		t.Fatal("first use on instance A reported as seen")
	}
	if !b.Seen("ten", "n", expiry) {
		t.Error("instance B did not see a nonce used on instance A")
	}
}

// The key expires with the contract, so the entry does not live forever.
func TestNonceExpires(t *testing.T) {
	c, mr := newCache(t)
	expiry := time.Now().Add(30 * time.Second)

	if c.Seen("ten", "n", expiry) {
		t.Fatal("first use reported as seen")
	}
	// Advance miniredis past any plausible TTL.
	mr.FastForward(2 * time.Minute)
	if c.Seen("ten", "n", expiry) {
		t.Error("nonce did not expire; a stale entry persisted")
	}
}

// The atomic SET NX means concurrent first-uses of the same nonce yield exactly
// one acceptance — no read-then-write race lets two through.
func TestConcurrentUseAdmitsExactlyOne(t *testing.T) {
	c, _ := newCache(t)
	expiry := time.Now().Add(time.Minute)

	const n = 50
	var wg sync.WaitGroup
	var mu sync.Mutex
	accepted := 0
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			if !c.Seen("ten", "race-nonce", expiry) {
				mu.Lock()
				accepted++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if accepted != 1 {
		t.Errorf("expected exactly one acceptance, got %d", accepted)
	}
}

// On a Redis error the default posture is fail-open (not seen), degrading
// replay protection rather than denying all traffic.
func TestFailOpenByDefault(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	mr.Close() // make every command fail

	var gotErr error
	c := redisreplay.New(client, redisreplay.OnError(func(e error) { gotErr = e }))
	if c.Seen("ten", "n", time.Now().Add(time.Minute)) {
		t.Error("default posture should fail open (report not seen) on a Redis error")
	}
	if gotErr == nil {
		t.Error("OnError was not invoked on a Redis failure")
	}
}

// FailClosed flips the posture: a Redis error denies rather than weakens.
func TestFailClosedOption(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	mr.Close()

	c := redisreplay.New(client, redisreplay.FailClosed(), redisreplay.OnError(func(error) {}))
	if !c.Seen("ten", "n", time.Now().Add(time.Minute)) {
		t.Error("FailClosed should report seen (deny) on a Redis error")
	}
}

// A nonce whose contract is essentially expired is still stored briefly, so a
// late in-flight duplicate cannot slip through, and Redis is never handed a
// non-positive TTL.
func TestNearExpiredNonceStillStored(t *testing.T) {
	now := time.Now()
	c, _ := newCache(t, redisreplay.WithClock(func() time.Time { return now }))
	// Expiry already in the past: TTL would be negative without the floor.
	if c.Seen("ten", "n", now.Add(-time.Second)) {
		t.Fatal("first use reported as seen")
	}
	if !c.Seen("ten", "n", now.Add(-time.Second)) {
		t.Error("a near-expired nonce was not remembered for its floor window")
	}
}
