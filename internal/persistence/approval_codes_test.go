package persistence_test

import (
	"context"
	"path/filepath"
	"regexp"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chrisokeke147/runtimex/internal/adapters/whatsapp"
	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/enforcement/approvals"
	"github.com/chrisokeke147/runtimex/internal/persistence"
)

// The durable store satisfies the adapter's interface structurally.
var _ whatsapp.CodeStore = (*persistence.ApprovalCodeStore)(nil)

type lastMessage struct {
	mu   sync.Mutex
	body string
}

func (l *lastMessage) Send(_ context.Context, _, body string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.body = body
	return nil
}

type oneNumber string

func (n oneNumber) Number(principal.TenantID, principal.SubjectID, string) (string, bool) {
	return string(n), true
}

var codeRe = regexp.MustCompile(`code (\d{6})`)

func testKey() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(7 * (i + 3))
	}
	return k
}

func codeRequest(id string) approvals.Request {
	return approvals.Request{
		ID: id, Tenant: tenantA, ParametersHash: "h", Channel: whatsapp.ChannelName,
		Approvers: []string{whatsapp.ApproverSelf}, Summary: "withdraw",
		ExpiresAt: time.Now().Add(3 * time.Minute),
	}
}

// The headline property: RuntimeX restarts between delivering a code and the
// subject replying, and the reply still resolves — given the same database and
// the same code key.
func TestApprovalCodeSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "codes.db")
	const number = "+12025550183"

	db1, err := persistence.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	msg := &lastMessage{}
	before := whatsapp.New(msg, oneNumber(number),
		whatsapp.WithCodeStore(db1.ApprovalCodeStore()), whatsapp.WithCodeKey(testKey()))
	if err := before.Deliver(context.Background(), codeRequest("req_restart")); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	m := codeRe.FindStringSubmatch(msg.body)
	if m == nil {
		t.Fatalf("no code sent: %q", msg.body)
	}
	db1.Close() // the process goes away

	db2, err := persistence.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	after := whatsapp.New(&lastMessage{}, oneNumber(number),
		whatsapp.WithCodeStore(db2.ApprovalCodeStore()), whatsapp.WithCodeKey(testKey()))

	id, d, matched := after.VerifyInbound("whatsapp:"+number, "Approve "+m[1])
	if !matched || id != "req_restart" {
		t.Fatalf("reply not matched to its request after restart: id=%q matched=%v", id, matched)
	}
	if !d.Authorized {
		t.Fatal("the correct code did not verify after restart")
	}
	// ...and it was consumed: a replay after the restart fails.
	if _, d, _ := after.VerifyInbound(number, m[1]); d.Authorized {
		t.Fatal("the code verified twice")
	}
}

// Single use holds at the database level under concurrent replies.
func TestDurableCodeSingleUseUnderConcurrency(t *testing.T) {
	db, err := persistence.Open(filepath.Join(t.TempDir(), "race.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	msg := &lastMessage{}
	ch := whatsapp.New(msg, oneNumber("+12025550183"),
		whatsapp.WithCodeStore(db.ApprovalCodeStore()), whatsapp.WithCodeKey(testKey()))
	if err := ch.Deliver(context.Background(), codeRequest("req_race")); err != nil {
		t.Fatal(err)
	}
	code := codeRe.FindStringSubmatch(msg.body)[1]

	var wins int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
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

func TestDurableCodeAttemptLimit(t *testing.T) {
	db, _ := persistence.Open(filepath.Join(t.TempDir(), "lim.db"))
	defer db.Close()
	msg := &lastMessage{}
	ch := whatsapp.New(msg, oneNumber("+12025550183"),
		whatsapp.WithCodeStore(db.ApprovalCodeStore()), whatsapp.WithCodeKey(testKey()))
	_ = ch.Deliver(context.Background(), codeRequest("req_lim"))
	code := codeRe.FindStringSubmatch(msg.body)[1]
	bad := "000000"
	if code == bad {
		bad = "111111"
	}
	for i := 0; i < whatsapp.MaxAttempts; i++ {
		ch.Verify("req_lim", bad, "x")
	}
	if ch.Verify("req_lim", code, "x").Authorized {
		t.Fatal("the durable store did not enforce the attempt limit")
	}
}

// A newer request to the same number supersedes an older one, and consuming the
// older one never unlinks the newer.
func TestDurableCodeIndexSupersession(t *testing.T) {
	db, _ := persistence.Open(filepath.Join(t.TempDir(), "idx.db"))
	defer db.Close()
	s := db.ApprovalCodeStore()
	exp := time.Now().Add(time.Minute)
	_ = s.Put("old", "m1", "+12025550183", exp)
	_ = s.Put("new", "m2", "+12025550183", exp)

	if id, ok, _ := s.RequestFor("+12025550183"); !ok || id != "new" {
		t.Fatalf("index points at %q, want the newer request", id)
	}
	if _, err := s.Consume("old"); err != nil {
		t.Fatal(err)
	}
	if id, ok, _ := s.RequestFor("+12025550183"); !ok || id != "new" {
		t.Fatalf("consuming the older request unlinked the newer one (index=%q ok=%v)", id, ok)
	}
}

func TestDurableCodePruneRemovesNumbers(t *testing.T) {
	db, _ := persistence.Open(filepath.Join(t.TempDir(), "prune.db"))
	defer db.Close()
	s := db.ApprovalCodeStore()
	now := time.Now()
	_ = s.Put("gone", "m", "+12025550111", now.Add(-time.Minute))
	_ = s.Put("live", "m", "+12025550183", now.Add(time.Minute))

	n, err := s.DeleteExpired(now)
	if err != nil || n != 1 {
		t.Fatalf("pruned %d, err %v; want 1", n, err)
	}
	if _, ok, _ := s.RequestFor("+12025550111"); ok {
		t.Error("an expired code's number was retained")
	}
	if _, ok, _ := s.RequestFor("+12025550183"); !ok {
		t.Error("a live code's number was pruned")
	}
}
