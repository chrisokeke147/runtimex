package whatsapp_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chrisokeke147/runtimex/internal/adapters/whatsapp"
)

func deliver(t *testing.T, ch *whatsapp.Channel, tr *recordingTransport, id string) string {
	t.Helper()
	if err := ch.Deliver(context.Background(), request(id)); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	_, body, _ := tr.snapshot()
	return extractCode(t, body)
}

func wrong(code string) string {
	if code == "000000" {
		return "111111"
	}
	return "000000"
}

// Guessing is bounded: after MaxAttempts wrong codes the code is destroyed, so
// even the correct code no longer works.
func TestWrongAttemptsLockTheCodeOut(t *testing.T) {
	tr := &recordingTransport{}
	ch := whatsapp.New(tr, staticNumbers{number: "+2348010000000", ok: true})
	code := deliver(t, ch, tr, "req_lock")

	for i := 0; i < whatsapp.MaxAttempts; i++ {
		if ch.Verify("req_lock", wrong(code), "x").Authorized {
			t.Fatal("a wrong code authorized")
		}
	}
	if ch.Verify("req_lock", code, "x").Authorized {
		t.Fatal("the correct code still worked after the attempt limit")
	}
}

// Fewer than MaxAttempts wrong guesses do not lock out the legitimate subject.
func TestAFewTyposDoNotLockOut(t *testing.T) {
	tr := &recordingTransport{}
	ch := whatsapp.New(tr, staticNumbers{number: "+2348010000000", ok: true})
	code := deliver(t, ch, tr, "req_typo")
	for i := 0; i < whatsapp.MaxAttempts-1; i++ {
		ch.Verify("req_typo", wrong(code), "x")
	}
	if !ch.Verify("req_typo", code, "x").Authorized {
		t.Fatal("the correct code was refused before the limit was reached")
	}
}

// Single use holds under concurrency: many simultaneous correct replies yield
// exactly one authorization.
func TestConcurrentCorrectRepliesAuthorizeOnce(t *testing.T) {
	tr := &recordingTransport{}
	ch := whatsapp.New(tr, staticNumbers{number: "+2348010000000", ok: true})
	code := deliver(t, ch, tr, "req_race")

	var wins int32
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ch.Verify("req_race", code, "x").Authorized {
				atomic.AddInt32(&wins, 1)
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d concurrent replies authorized, want exactly 1", wins)
	}
}

// A code is bound to its request: it cannot approve a different one.
func TestCodeIsBoundToItsRequest(t *testing.T) {
	tr := &recordingTransport{}
	ch := whatsapp.New(tr, staticNumbers{number: "+2348010000000", ok: true})
	codeA := deliver(t, ch, tr, "req_a")
	codeB := deliver(t, ch, tr, "req_b")
	if codeA == codeB {
		t.Skip("codes collided by chance")
	}
	if ch.Verify("req_b", codeA, "x").Authorized {
		t.Fatal("request A's code approved request B")
	}
}

// What is stored is a keyed MAC, not a plain hash of the code: a stolen store
// cannot be brute-forced over the 10^6 code space without the key.
func TestStoredValueIsKeyedNotPlainHash(t *testing.T) {
	tr := &recordingTransport{}
	store := whatsapp.NewMemoryCodeStore()
	ch := whatsapp.New(tr, staticNumbers{number: "+2348010000000", ok: true}, whatsapp.WithCodeStore(store))
	code := deliver(t, ch, tr, "req_mac")

	stored, _, _, ok, err := store.Get("req_mac")
	if err != nil || !ok {
		t.Fatalf("nothing stored: %v", err)
	}
	plain := sha256.Sum256([]byte(code))
	if stored == hex.EncodeToString(plain[:]) || stored == code {
		t.Fatal("the stored value is recoverable without the key")
	}
}

// Two processes sharing a store and a key agree; a different key cannot verify.
// This is what makes a durable store survive a restart only when the operator
// supplies a stable key.
func TestCodeVerifiesOnlyUnderTheSameKey(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	other := make([]byte, 32)
	for i := range other {
		other[i] = byte(200 - i)
	}

	store := whatsapp.NewMemoryCodeStore()
	tr := &recordingTransport{}
	first := whatsapp.New(tr, staticNumbers{number: "+2348010000000", ok: true},
		whatsapp.WithCodeStore(store), whatsapp.WithCodeKey(key))
	code := deliver(t, first, tr, "req_key")

	stranger := whatsapp.New(tr, staticNumbers{number: "+2348010000000", ok: true},
		whatsapp.WithCodeStore(store), whatsapp.WithCodeKey(other))
	if stranger.Verify("req_key", code, "x").Authorized {
		t.Fatal("a channel with a different key verified the code")
	}

	restarted := whatsapp.New(tr, staticNumbers{number: "+2348010000000", ok: true},
		whatsapp.WithCodeStore(store), whatsapp.WithCodeKey(key))
	if !restarted.Verify("req_key", code, "x").Authorized {
		t.Fatal("a channel with the same key and store did not verify the code")
	}
}

// A short key is refused in favour of the random default, so a weak configured
// secret never becomes the MAC key.
func TestShortCodeKeyIsIgnored(t *testing.T) {
	store := whatsapp.NewMemoryCodeStore()
	tr := &recordingTransport{}
	weak := []byte("too-short")
	a := whatsapp.New(tr, staticNumbers{number: "+2348010000000", ok: true},
		whatsapp.WithCodeStore(store), whatsapp.WithCodeKey(weak))
	code := deliver(t, a, tr, "req_weak")

	b := whatsapp.New(tr, staticNumbers{number: "+2348010000000", ok: true},
		whatsapp.WithCodeStore(store), whatsapp.WithCodeKey(weak))
	if b.Verify("req_weak", code, "x").Authorized {
		t.Fatal("the weak key was used: a second channel reproduced the MAC")
	}
}

func TestExpiredCodeIsDestroyed(t *testing.T) {
	now := time.Now()
	clock := func() time.Time { return now }
	tr := &recordingTransport{}
	ch := whatsapp.New(tr, staticNumbers{number: "+2348010000000", ok: true}, whatsapp.WithClock(clock))
	code := deliver(t, ch, tr, "req_exp")
	now = now.Add(time.Hour)
	if ch.Verify("req_exp", code, "x").Authorized {
		t.Fatal("an expired code authorized")
	}
}
