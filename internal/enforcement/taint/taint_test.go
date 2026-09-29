package taint

import (
	"testing"
	"time"
)

func TestMarkAndLookupBySessionOrSubject(t *testing.T) {
	s := New()
	s.Mark("ten_a", "sess_1", "usr_1", Finding{Class: "injection.instruction_override", Origin: "deterministic"})

	if cls, ok := s.Tainted("ten_a", "sess_1", ""); !ok || cls[0] != "injection.instruction_override" {
		t.Fatalf("session lookup: %v %v", cls, ok)
	}
	// The subject is tainted too: a new session for the same subject still sees it.
	if _, ok := s.Tainted("ten_a", "sess_other", "usr_1"); !ok {
		t.Error("subject taint not found from another session")
	}
	if _, ok := s.Tainted("ten_a", "sess_2", "usr_2"); ok {
		t.Error("an unrelated session and subject are tainted")
	}
}

func TestTaintNeverCrossesTenants(t *testing.T) {
	s := New()
	s.Mark("ten_a", "sess_1", "usr_1", Finding{Class: "injection.role_hijack"})
	if _, ok := s.Tainted("ten_b", "sess_1", "usr_1"); ok {
		t.Fatal("a taint in one tenant was visible in another")
	}
}

func TestTaintExpires(t *testing.T) {
	now := time.Now()
	s := New(WithTTL(time.Minute), WithClock(func() time.Time { return now }))
	s.Mark("ten_a", "sess_1", "", Finding{Class: "injection.exfil_link"})
	now = now.Add(2 * time.Minute)
	if _, ok := s.Tainted("ten_a", "sess_1", ""); ok {
		t.Fatal("an expired taint is still reported")
	}
}

func TestEmptyKeysAreIgnored(t *testing.T) {
	s := New()
	s.Mark("ten_a", "", "", Finding{Class: "injection.x"})
	s.Mark("", "sess", "", Finding{Class: "injection.x"})
	if len(s.entries) != 0 {
		t.Fatalf("stored %d entries for unkeyed findings", len(s.entries))
	}
}

func TestMemoryIsBounded(t *testing.T) {
	now := time.Now()
	s := New(WithMaxKeys(10), WithClock(func() time.Time { now = now.Add(time.Millisecond); return now }))
	for i := 0; i < 50; i++ {
		s.Mark("ten_a", string(rune('a'+i%26))+string(rune('A'+i/26)), "", Finding{Class: "injection.x"})
	}
	if len(s.entries) > 10 {
		t.Fatalf("%d keys retained, want at most 10", len(s.entries))
	}
	for i := 0; i < 100; i++ {
		s.Mark("ten_a", "sess", "", Finding{Class: "injection.x"})
	}
	if n := len(s.entries[key("ten_a", "session", "sess")]); n > MaxFindingsPerKey {
		t.Fatalf("%d findings retained for one key", n)
	}
}
