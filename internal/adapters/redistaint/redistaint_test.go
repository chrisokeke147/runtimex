package redistaint_test

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/chrisokeke147/runtimex/internal/adapters/redistaint"
	"github.com/chrisokeke147/runtimex/internal/enforcement/taint"
	"github.com/redis/go-redis/v9"
)

func newStore(t *testing.T, opts ...redistaint.Option) (*redistaint.Store, *miniredis.Miniredis, *redis.Client) {
	t.Helper()
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("miniredis: %v", err)
	}
	t.Cleanup(mr.Close)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1})
	t.Cleanup(func() { _ = client.Close() })
	return redistaint.New(client, opts...), mr, client
}

func TestMarkAndLookupBySessionOrSubject(t *testing.T) {
	s, _, _ := newStore(t)
	s.Mark("ten_a", "sess_1", "usr_1", taint.Finding{Class: "injection.instruction_override", Origin: "deterministic", Source: "https://x"})

	if cls, ok := s.Tainted("ten_a", "sess_1", ""); !ok || len(cls) != 1 || cls[0] != "injection.instruction_override" {
		t.Fatalf("session lookup: %v %v", cls, ok)
	}
	if _, ok := s.Tainted("ten_a", "sess_other", "usr_1"); !ok {
		t.Error("subject taint not found from another session")
	}
	if _, ok := s.Tainted("ten_a", "sess_2", "usr_2"); ok {
		t.Error("an unrelated session and subject are tainted")
	}
}

// The point of the adapter: two gateway instances share one view.
func TestTaintIsSharedAcrossInstances(t *testing.T) {
	a, mr, _ := newStore(t)
	other := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = other.Close() })
	b := redistaint.New(other)

	a.Mark("ten_a", "sess_1", "", taint.Finding{Class: "injection.role_hijack"})
	if cls, ok := b.Tainted("ten_a", "sess_1", ""); !ok || cls[0] != "injection.role_hijack" {
		t.Fatalf("instance B did not see instance A's taint: %v %v", cls, ok)
	}
}

func TestTaintNeverCrossesTenants(t *testing.T) {
	s, _, _ := newStore(t)
	s.Mark("ten_a", "sess_1", "usr_1", taint.Finding{Class: "injection.role_hijack"})
	if _, ok := s.Tainted("ten_b", "sess_1", "usr_1"); ok {
		t.Fatal("a taint in one tenant was visible in another")
	}
}

// Length-prefixed keys: a tenant or id containing the separator cannot alias
// another tenant's key.
func TestKeysCannotCollide(t *testing.T) {
	s, _, _ := newStore(t)
	s.Mark("ten:a", "session:x", "", taint.Finding{Class: "injection.x"})
	if _, ok := s.Tainted("ten", "a:session:x", ""); ok {
		t.Fatal("crafted ids aliased another tenant's taint")
	}
}

func TestTaintExpires(t *testing.T) {
	now := time.Now()
	s, _, _ := newStore(t, redistaint.WithTTL(time.Minute), redistaint.WithClock(func() time.Time { return now }))
	s.Mark("ten_a", "sess_1", "", taint.Finding{Class: "injection.exfil_link"})
	now = now.Add(2 * time.Minute)
	if _, ok := s.Tainted("ten_a", "sess_1", ""); ok {
		t.Fatal("an expired taint is still reported")
	}
}

func TestKeyExpiresInRedis(t *testing.T) {
	s, mr, _ := newStore(t, redistaint.WithTTL(time.Minute))
	s.Mark("ten_a", "sess_1", "", taint.Finding{Class: "injection.x"})
	if len(mr.Keys()) != 1 {
		t.Fatalf("keys: %v", mr.Keys())
	}
	mr.FastForward(2 * time.Minute)
	if len(mr.Keys()) != 0 {
		t.Fatalf("taint key outlived its TTL: %v", mr.Keys())
	}
}

func TestFindingsPerKeyAreCapped(t *testing.T) {
	now := time.Now()
	s, _, client := newStore(t, redistaint.WithClock(func() time.Time { now = now.Add(time.Millisecond); return now }))
	for i := 0; i < taint.MaxFindingsPerKey+20; i++ {
		s.Mark("ten_a", "sess_1", "", taint.Finding{Class: fmt.Sprintf("injection.c%02d", i)})
	}
	var n int64
	for _, k := range mustKeys(t, client) {
		n = client.ZCard(t.Context(), k).Val()
	}
	if n != taint.MaxFindingsPerKey {
		t.Fatalf("%d findings retained, want %d", n, taint.MaxFindingsPerKey)
	}
	cls, _ := s.Tainted("ten_a", "sess_1", "")
	if cls[0] != "injection.c20" {
		t.Errorf("oldest kept %q, want the newest %d", cls[0], taint.MaxFindingsPerKey)
	}
}

func TestRepeatedFindingIsNotDuplicated(t *testing.T) {
	s, _, client := newStore(t)
	for i := 0; i < 5; i++ {
		s.Mark("ten_a", "sess_1", "", taint.Finding{Class: "injection.x", Origin: "deterministic"})
	}
	for _, k := range mustKeys(t, client) {
		if n := client.ZCard(t.Context(), k).Val(); n != 1 {
			t.Fatalf("%d members for one repeated finding", n)
		}
	}
}

func TestEmptyKeysAreIgnored(t *testing.T) {
	s, mr, _ := newStore(t)
	s.Mark("ten_a", "", "", taint.Finding{Class: "injection.x"})
	s.Mark("", "sess", "", taint.Finding{Class: "injection.x"})
	s.Mark("ten_a", "sess", "", taint.Finding{})
	if len(mr.Keys()) != 0 {
		t.Fatalf("stored keys for unkeyed findings: %v", mr.Keys())
	}
	if _, ok := s.Tainted("", "sess", ""); ok {
		t.Error("an empty tenant reported tainted")
	}
}

// Default posture: an unreachable store makes RuntimeX more careful, not less.
func TestUnavailableStoreFailsClosed(t *testing.T) {
	var errs atomic.Int32
	s, mr, _ := newStore(t, redistaint.OnError(func(error) { errs.Add(1) }))
	mr.Close()
	cls, ok := s.Tainted("ten_a", "sess_1", "")
	if !ok || len(cls) != 1 || cls[0] != redistaint.ClassUnavailable {
		t.Fatalf("unreachable store: %v %v, want tainted with %s", cls, ok, redistaint.ClassUnavailable)
	}
	s.Mark("ten_a", "sess_1", "", taint.Finding{Class: "injection.x"})
	if errs.Load() < 2 {
		t.Errorf("OnError called %d times, want a call for both the read and the write", errs.Load())
	}
}

func TestFailOpenOption(t *testing.T) {
	var last atomic.Value
	s, mr, _ := newStore(t, redistaint.FailOpen(), redistaint.OnError(func(e error) { last.Store(e) }))
	mr.Close()
	if _, ok := s.Tainted("ten_a", "sess_1", ""); ok {
		t.Fatal("FailOpen store reported tainted on error")
	}
	if e, _ := last.Load().(error); e == nil {
		t.Error("the error was not reported")
	}
}

func mustKeys(t *testing.T, c *redis.Client) []string {
	t.Helper()
	ks, err := c.Keys(t.Context(), "rtx:taint:*").Result()
	if err != nil || len(ks) == 0 {
		t.Fatalf("keys: %v %v", ks, err)
	}
	return ks
}
