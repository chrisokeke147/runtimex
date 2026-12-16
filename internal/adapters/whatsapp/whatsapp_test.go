package whatsapp_test

import (
	"context"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chrisokeke147/runtimex/internal/adapters/whatsapp"
	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/enforcement/approvals"
)

// recordingTransport captures what would have been sent, so the OTP loop runs
// with no network and no provider account.
type recordingTransport struct {
	mu   sync.Mutex
	to   string
	body string
	sent int
	fail error
}

func (r *recordingTransport) Send(_ context.Context, to, body string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail != nil {
		return r.fail
	}
	r.to, r.body, r.sent = to, body, r.sent+1
	return nil
}

func (r *recordingTransport) snapshot() (string, string, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.to, r.body, r.sent
}

// staticNumbers resolves every approver to one number.
type staticNumbers struct {
	number string
	ok     bool
}

func (s staticNumbers) Number(principal.TenantID, principal.SubjectID, string) (string, bool) {
	return s.number, s.ok
}

var codeRe = regexp.MustCompile(`code (\d{6})`)

func extractCode(t *testing.T, body string) string {
	t.Helper()
	m := codeRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no code in message body: %q", body)
	}
	return m[1]
}

func request(id string) approvals.Request {
	return approvals.Request{
		ID:             id,
		Tenant:         "ten_try",
		ParametersHash: "hash-abc",
		Channel:        whatsapp.ChannelName,
		Approvers:      []string{"subject:self"},
		Summary:        "Withdraw 240,000.00 NGN",
		ExpiresAt:      time.Now().Add(3 * time.Minute),
	}
}

func TestDeliverSendsCodeToRegisteredNumber(t *testing.T) {
	tr := &recordingTransport{}
	ch := whatsapp.New(tr, staticNumbers{number: "+2348010000000", ok: true})

	if err := ch.Deliver(context.Background(), request("apr_1")); err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	to, body, sent := tr.snapshot()
	if sent != 1 || to != "+2348010000000" {
		t.Fatalf("sent=%d to=%q", sent, to)
	}
	if !strings.Contains(body, "Withdraw 240,000.00 NGN") {
		t.Errorf("summary missing from message: %q", body)
	}
	if codeRe.FindString(body) == "" {
		t.Errorf("no code in message: %q", body)
	}
}

func TestDeliverFailsWithoutANumber(t *testing.T) {
	ch := whatsapp.New(&recordingTransport{}, staticNumbers{ok: false})
	if err := ch.Deliver(context.Background(), request("apr_1")); err == nil {
		t.Error("Deliver succeeded with no registered number")
	}
}

// A failed send leaves no live code behind, so a later guess cannot succeed
// against a request that was never delivered.
func TestFailedSendLeavesNoLiveCode(t *testing.T) {
	tr := &recordingTransport{fail: context.DeadlineExceeded}
	ch := whatsapp.New(tr, staticNumbers{number: "+2348010000000", ok: true})
	_ = ch.Deliver(context.Background(), request("apr_1"))

	// Even the correct-looking flow cannot authorize: no code was stored.
	if d := ch.Verify("apr_1", "000000", "self"); d.Authorized {
		t.Error("a request whose delivery failed produced an authorized response")
	}
}

func TestCorrectCodeAuthorizes(t *testing.T) {
	tr := &recordingTransport{}
	ch := whatsapp.New(tr, staticNumbers{number: "+2348010000000", ok: true})
	_ = ch.Deliver(context.Background(), request("apr_1"))
	_, body, _ := tr.snapshot()
	code := extractCode(t, body)

	d := ch.Verify("apr_1", code, "subject:self")
	if !d.Authorized {
		t.Error("correct code did not authorize")
	}
}

func TestWrongCodeDoesNotAuthorize(t *testing.T) {
	tr := &recordingTransport{}
	ch := whatsapp.New(tr, staticNumbers{number: "+2348010000000", ok: true})
	_ = ch.Deliver(context.Background(), request("apr_1"))

	if d := ch.Verify("apr_1", "999999", "self"); d.Authorized {
		t.Error("a wrong code authorized")
	}
}

// A code is single-use: replaying it after it has been accepted does not
// authorize again.
func TestCodeIsSingleUse(t *testing.T) {
	tr := &recordingTransport{}
	ch := whatsapp.New(tr, staticNumbers{number: "+2348010000000", ok: true})
	_ = ch.Deliver(context.Background(), request("apr_1"))
	_, body, _ := tr.snapshot()
	code := extractCode(t, body)

	if d := ch.Verify("apr_1", code, "self"); !d.Authorized {
		t.Fatal("first use should authorize")
	}
	if d := ch.Verify("apr_1", code, "self"); d.Authorized {
		t.Error("the same code authorized twice")
	}
}

func TestExpiredCodeDoesNotAuthorize(t *testing.T) {
	now := time.Now()
	tr := &recordingTransport{}
	ch := whatsapp.New(tr, staticNumbers{number: "+2348010000000", ok: true},
		whatsapp.WithClock(func() time.Time { return now }))

	r := request("apr_1")
	r.ExpiresAt = now.Add(time.Minute)
	_ = ch.Deliver(context.Background(), r)
	_, body, _ := tr.snapshot()
	code := extractCode(t, body)

	// Advance past expiry.
	now = now.Add(2 * time.Minute)
	if d := ch.Verify("apr_1", code, "self"); d.Authorized {
		t.Error("an expired code authorized")
	}
}

func TestUnknownRequestDoesNotAuthorize(t *testing.T) {
	ch := whatsapp.New(&recordingTransport{}, staticNumbers{number: "+2348010000000", ok: true})
	if d := ch.Verify("apr_never_sent", "000000", "self"); d.Authorized {
		t.Error("an unknown request authorized")
	}
}
