package semantic

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chrisokeke147/runtimex/internal/enforcement/taint"
)

type fakeClassifier struct {
	mu      sync.Mutex
	block   chan struct{}
	err     error
	score   float64
	flagged bool
	seen    []string
}

func (f *fakeClassifier) Classify(ctx context.Context, text string) (Result, error) {
	if f.block != nil {
		select {
		case <-f.block:
		case <-ctx.Done():
			return Result{}, ctx.Err()
		}
	}
	f.mu.Lock()
	f.seen = append(f.seen, text)
	f.mu.Unlock()
	if f.err != nil {
		return Result{}, f.err
	}
	return Result{Injection: f.flagged, Score: f.score, Label: "test"}, nil
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met in time")
}

func TestFlaggedContentTaintsTheSession(t *testing.T) {
	store := taint.New()
	s, err := New(&fakeClassifier{flagged: true, score: 0.95}, store, Options{Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if !s.Submit(Job{Tenant: "ten_a", Session: "sess_1", Source: "https://page", Text: "x"}) {
		t.Fatal("submit refused")
	}
	waitFor(t, func() bool { _, ok := store.Tainted("ten_a", "sess_1", ""); return ok })
	cls, _ := store.Tainted("ten_a", "sess_1", "")
	if cls[0] != ClassSemantic {
		t.Fatalf("classes %v", cls)
	}
}

func TestBelowThresholdAndErrorsDoNotTaint(t *testing.T) {
	for name, c := range map[string]*fakeClassifier{
		"low score":   {flagged: true, score: 0.5},
		"not flagged": {flagged: false, score: 0.99},
		"error":       {err: errors.New("classifier down")},
	} {
		store := taint.New()
		s, _ := New(c, store, Options{Threshold: 0.8, Logger: quiet()})
		s.Submit(Job{Tenant: "ten_a", Session: "s", Text: "x"})
		s.Close() // waits for the job
		if _, ok := store.Tainted("ten_a", "s", ""); ok {
			t.Errorf("%s: session tainted", name)
		}
	}
}

// A slow or stuck classifier must never block the caller: a full queue drops.
func TestFullQueueDropsInsteadOfBlocking(t *testing.T) {
	c := &fakeClassifier{block: make(chan struct{}), flagged: true, score: 1}
	s, _ := New(c, taint.New(), Options{Workers: 1, QueueSize: 2, Logger: quiet()})

	done := make(chan struct{})
	go func() {
		for i := 0; i < 20; i++ {
			s.Submit(Job{Tenant: "ten_a", Session: "s", Text: "x"})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Submit blocked on a stuck classifier")
	}
	if s.Stats().Dropped == 0 {
		t.Error("nothing was dropped although the queue was full")
	}
	close(c.block)
	s.Close()
}

func TestTimeoutIsEnforced(t *testing.T) {
	c := &fakeClassifier{block: make(chan struct{}), flagged: true, score: 1}
	store := taint.New()
	s, _ := New(c, store, Options{Timeout: 20 * time.Millisecond, Logger: quiet()})
	s.Submit(Job{Tenant: "ten_a", Session: "s", Text: "x"})
	waitFor(t, func() bool { return s.Stats().Failed == 1 })
	s.Close()
	if _, ok := store.Tainted("ten_a", "s", ""); ok {
		t.Fatal("a timed-out classification tainted the session")
	}
}

func TestUnkeyedOrEmptyJobsAreRefused(t *testing.T) {
	s, _ := New(&fakeClassifier{}, taint.New(), Options{Logger: quiet()})
	defer s.Close()
	if s.Submit(Job{Tenant: "ten_a", Text: "x"}) {
		t.Error("a job with no session or subject was accepted")
	}
	if s.Submit(Job{Tenant: "ten_a", Session: "s"}) {
		t.Error("an empty job was accepted")
	}
}

func TestContentIsNotLogged(t *testing.T) {
	var buf strings.Builder
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	s, _ := New(&fakeClassifier{err: errors.New("boom"), flagged: true, score: 1}, taint.New(), Options{Logger: logger})
	s.Submit(Job{Tenant: "ten_a", Session: "s", Text: "TOP-SECRET-CONTENT"})
	s.Close()
	if strings.Contains(buf.String(), "TOP-SECRET-CONTENT") {
		t.Fatal("classified content appeared in the log")
	}
}
