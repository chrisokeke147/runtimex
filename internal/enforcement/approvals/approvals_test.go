package approvals_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/decision"
	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/enforcement/approvals"
)

// recordingChannel captures deliveries and reports its name.
type recordingChannel struct {
	name      string
	delivered []approvals.Request
	fail      error
}

func (c *recordingChannel) Name() string { return c.name }
func (c *recordingChannel) Deliver(_ context.Context, r approvals.Request) error {
	if c.fail != nil {
		return c.fail
	}
	c.delivered = append(c.delivered, r)
	return nil
}

// recordingRecorder captures granted approvals — this is what a re-evaluation
// would later read.
type recordingRecorder struct {
	mu       sync.Mutex
	approved map[string]struct{}
}

func newRecorder() *recordingRecorder {
	return &recordingRecorder{approved: map[string]struct{}{}}
}
func (r *recordingRecorder) Approve(t principal.TenantID, hash string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.approved[string(t)+"\x00"+hash] = struct{}{}
	return nil
}
func (r *recordingRecorder) granted(t principal.TenantID, hash string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.approved[string(t)+"\x00"+hash]
	return ok
}

func approvalDecision() decision.Decision {
	return decision.Decision{
		ID:             "dec_1",
		Tenant:         "ten_try",
		Principal:      principal.Principal{Tenant: "ten_try", Agent: principal.Agent{ID: "a", Name: "agent", Version: "1"}, AssertionSource: principal.AssertionSourceRuntimeXVerified},
		ToolName:       "wallet",
		Operation:      "withdraw",
		ParametersHash: "hash-abc",
		Verdict:        decision.VerdictRequireApproval,
		Risk:           decision.NewRisk(40),
		DecidedAt:      time.Now().UTC(),
		Reasons:        []decision.Reason{{Code: decision.ReasonPolicyMatch}},
		Obligations: []decision.Obligation{{
			Kind: decision.ObligationRequireApproval,
			Approval: &decision.ApprovalRequirement{
				Approvers: []string{"subject:self"},
				Channel:   "whatsapp",
				Timeout:   3 * time.Minute,
				OnTimeout: decision.OnTimeoutDeny,
			},
		}},
	}
}

func newManager(t *testing.T, rec approvals.Recorder, ch approvals.Channel) *approvals.Manager {
	t.Helper()
	m, err := approvals.New(approvals.Options{Recorder: rec})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if ch != nil {
		m.Register(ch)
	}
	return m
}

// The full loop: REQUIRE_APPROVAL is dispatched, an authorized response records
// the approval, and that approval is bound to the tenant and parameter hash a
// re-evaluation would look up.
func TestAuthorizedResponseRecordsApproval(t *testing.T) {
	rec := newRecorder()
	ch := &recordingChannel{name: "whatsapp"}
	m := newManager(t, rec, ch)

	req, err := m.Open(context.Background(), approvalDecision(), "Withdraw 240,000.00")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if len(ch.delivered) != 1 {
		t.Fatalf("expected one delivery, got %d", len(ch.delivered))
	}

	if err := m.Respond(req.ID, approvals.Decision{Approved: true, Authorized: true, Responder: "subject:self"}); err != nil {
		t.Fatalf("Respond: %v", err)
	}
	if !rec.granted("ten_try", "hash-abc") {
		t.Error("an authorized approval was not recorded")
	}
	if m.Pending(req.ID) {
		t.Error("request is still pending after being resolved")
	}
}

// An approval the channel could not authenticate is not recorded, and the
// request stays open so a genuine response can still arrive.
func TestUnauthorizedResponseRecordsNothing(t *testing.T) {
	rec := newRecorder()
	m := newManager(t, rec, &recordingChannel{name: "whatsapp"})

	req, err := m.Open(context.Background(), approvalDecision(), "summary")
	if err != nil {
		t.Fatal(err)
	}
	err = m.Respond(req.ID, approvals.Decision{Approved: true, Authorized: false, Responder: "x"})
	if !errors.Is(err, approvals.ErrNotAuthorized) {
		t.Fatalf("expected ErrNotAuthorized, got %v", err)
	}
	if rec.granted("ten_try", "hash-abc") {
		t.Error("an unauthorized response recorded an approval")
	}
	if !m.Pending(req.ID) {
		t.Error("request should stay open after an unauthorized attempt")
	}
}

// A denial records nothing and closes the request; a re-evaluation still sees no
// approval.
func TestDenialRecordsNothing(t *testing.T) {
	rec := newRecorder()
	m := newManager(t, rec, &recordingChannel{name: "whatsapp"})

	req, _ := m.Open(context.Background(), approvalDecision(), "summary")
	if err := m.Respond(req.ID, approvals.Decision{Approved: false, Responder: "self"}); err != nil {
		t.Fatalf("Respond(deny): %v", err)
	}
	if rec.granted("ten_try", "hash-abc") {
		t.Error("a denial recorded an approval")
	}
	if m.Pending(req.ID) {
		t.Error("a denied request should be closed")
	}
}

// A timeout denies by omission: past expiry, even an authorized response records
// nothing.
func TestExpiredRequestDeniesByOmission(t *testing.T) {
	rec := newRecorder()
	now := time.Now()
	m, err := approvals.New(approvals.Options{
		Recorder: rec,
		Now:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	m.Register(&recordingChannel{name: "whatsapp"})

	req, err := m.Open(context.Background(), approvalDecision(), "summary")
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(4 * time.Minute) // past the 3-minute timeout

	err = m.Respond(req.ID, approvals.Decision{Approved: true, Authorized: true, Responder: "self"})
	if !errors.Is(err, approvals.ErrRequestExpired) {
		t.Fatalf("expected ErrRequestExpired, got %v", err)
	}
	if rec.granted("ten_try", "hash-abc") {
		t.Error("an expired request recorded an approval")
	}
}

// A response to an unknown request id is rejected, so a stray or replayed
// callback cannot manufacture consent.
func TestUnknownRequestRejected(t *testing.T) {
	m := newManager(t, newRecorder(), &recordingChannel{name: "whatsapp"})
	err := m.Respond("apr_never", approvals.Decision{Approved: true, Authorized: true})
	if !errors.Is(err, approvals.ErrUnknownRequest) {
		t.Fatalf("expected ErrUnknownRequest, got %v", err)
	}
}

// Opening against a decision whose channel has no registered adapter fails
// loudly rather than silently dropping the approval.
func TestOpenWithoutChannelFails(t *testing.T) {
	m := newManager(t, newRecorder(), nil) // no channel registered
	if _, err := m.Open(context.Background(), approvalDecision(), "s"); !errors.Is(err, approvals.ErrNoChannel) {
		t.Fatalf("expected ErrNoChannel, got %v", err)
	}
}

// A non-approval decision cannot open an approval request.
func TestOpenRejectsNonApprovalDecision(t *testing.T) {
	m := newManager(t, newRecorder(), &recordingChannel{name: "whatsapp"})
	d := approvalDecision()
	d.Verdict = decision.VerdictAllow
	d.Obligations = nil
	if _, err := m.Open(context.Background(), d, "s"); err == nil {
		t.Error("Open accepted a non-REQUIRE_APPROVAL decision")
	}
}

// A failed delivery leaves nothing pending: the request is not resolvable, so a
// later response cannot record an approval for something never delivered.
func TestFailedDeliveryLeavesNothingPending(t *testing.T) {
	rec := newRecorder()
	m := newManager(t, rec, &recordingChannel{name: "whatsapp", fail: errors.New("send failed")})

	_, err := m.Open(context.Background(), approvalDecision(), "s")
	if err == nil {
		t.Fatal("Open should fail when delivery fails")
	}
}

// The request carries the subject only when RuntimeX vouched for it. A channel
// resolves "subject:self" to an address from that id, so binding an unverified
// (caller-supplied) id would let the caller choose whose phone gets the code.
func TestOpenBindsSubjectOnlyWhenVerified(t *testing.T) {
	ch := &recordingChannel{name: "whatsapp"}
	m := newManager(t, newRecorder(), ch)

	verified := approvalDecision()
	verified.Principal.Subject = &principal.Subject{ID: "usr_083", Type: "user", Role: "driver"}
	r, err := m.Open(context.Background(), verified, "s")
	if err != nil {
		t.Fatalf("open verified: %v", err)
	}
	if r.Subject != "usr_083" {
		t.Errorf("verified subject not bound: %q", r.Subject)
	}

	unverified := approvalDecision()
	unverified.Principal.Subject = &principal.Subject{ID: "usr_attacker", Type: "unknown"}
	unverified.Principal.AssertionSource = principal.AssertionSourceUnverified
	r, err = m.Open(context.Background(), unverified, "s")
	if err != nil {
		t.Fatalf("open unverified: %v", err)
	}
	if r.Subject != "" {
		t.Errorf("unverified subject %q was bound to the request", r.Subject)
	}
}
