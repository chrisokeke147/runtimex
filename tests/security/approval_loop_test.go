package security_test

import (
	"context"
	"regexp"
	"sync"
	"testing"

	"github.com/chrisokeke147/runtimex/internal/adapters/whatsapp"
	"github.com/chrisokeke147/runtimex/internal/core/decision"
	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/enforcement/approvals"
)

// capturingTransport records the message the WhatsApp channel would send, so the
// OTP loop runs with no network.
type capturingTransport struct {
	mu   sync.Mutex
	body string
}

func (c *capturingTransport) Send(_ context.Context, _, body string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.body = body
	return nil
}
func (c *capturingTransport) lastBody() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.body
}

// fixedNumbers resolves any approver to one number.
type fixedNumbers struct{}

func (fixedNumbers) Number(principal.TenantID, principal.SubjectID, string) (string, bool) {
	return "+2348010000000", true
}

var otpRe = regexp.MustCompile(`code (\d{6})`)

// TestApprovalLoopEndToEnd is the proof that the REQUIRE_APPROVAL verdict is now
// a real out-of-band loop, not just a recorded intention.
//
//	driver withdrawal -> REQUIRE_APPROVAL
//	  -> WhatsApp OTP delivered to the subject's registered number
//	  -> subject replies with the code -> approval recorded
//	  -> re-evaluation -> ALLOW_WITH_OBLIGATIONS
//
// Every step runs the production PDP, the real approvals Manager, and the real
// WhatsApp channel. Only the message transport is a test double.
func TestApprovalLoopEndToEnd(t *testing.T) {
	e := newEnv(t)

	transport := &capturingTransport{}
	channel := whatsapp.New(transport, fixedNumbers{})
	mgr, err := approvals.New(approvals.Options{Recorder: e.approvals})
	if err != nil {
		t.Fatalf("approvals.New: %v", err)
	}
	mgr.Register(channel)

	const params = `{"amount_minor":24000000,"currency":"NGN"}`

	// 1. The driver's withdrawal requires approval.
	ac := e.contract(t, agentKey, driverID, "withdraw", params)
	first := e.decide(t, ac)
	if first.Decision.Verdict != decision.VerdictRequireApproval {
		t.Fatalf("step 1: verdict = %s, want REQUIRE_APPROVAL", first.Decision.Verdict)
	}

	// 2. Open the approval: the channel delivers an OTP out of band.
	req, err := mgr.Open(context.Background(), first.Decision, "Withdraw 240,000.00 NGN")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	body := transport.lastBody()
	m := otpRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no OTP delivered: %q", body)
	}
	code := m[1]

	// A wrong code does not unblock the action.
	if err := mgr.Respond(req.ID, channel.Verify(req.ID, "000000", driverID)); err == nil {
		t.Error("a wrong code was accepted")
	}
	if e.approvals.Granted(ac.Tenant, ac.ParametersHash) {
		t.Fatal("a wrong code recorded an approval")
	}

	// 3. The subject replies with the correct code; the approval is recorded.
	if err := mgr.Respond(req.ID, channel.Verify(req.ID, code, driverID)); err != nil {
		t.Fatalf("Respond with correct code: %v", err)
	}
	if !e.approvals.Granted(ac.Tenant, ac.ParametersHash) {
		t.Fatal("the correct code did not record an approval")
	}

	// 4. Re-evaluation now permits the action.
	second := e.decide(t, e.contract(t, agentKey, driverID, "withdraw", params))
	if second.Decision.Verdict != decision.VerdictAllowWithObligations {
		t.Fatalf("step 4: verdict = %s, want ALLOW_WITH_OBLIGATIONS", second.Decision.Verdict)
	}

	// The whole chain remains verifiable.
	e.verifyChain()
}

// The OTP message must never carry the parameter values it is approving.
func TestApprovalMessageCarriesNoParameterValues(t *testing.T) {
	e := newEnv(t)
	transport := &capturingTransport{}
	channel := whatsapp.New(transport, fixedNumbers{})
	mgr, _ := approvals.New(approvals.Options{Recorder: e.approvals})
	mgr.Register(channel)

	ac := e.contract(t, agentKey, driverID, "withdraw", `{"amount_minor":24000000,"account_number":"9998887776"}`)
	first := e.decide(t, ac)

	// A summary is caller-built from safe values; the raw account number must
	// not leak into it here.
	if _, err := mgr.Open(context.Background(), first.Decision, "Withdraw from your wallet"); err != nil {
		t.Fatal(err)
	}
	if body := transport.lastBody(); regexp.MustCompile(`9998887776`).MatchString(body) {
		t.Errorf("the approval message leaked a parameter value: %q", body)
	}
}
