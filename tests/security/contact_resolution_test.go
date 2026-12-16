package security_test

import (
	"context"
	"sync"
	"testing"

	"github.com/chrisokeke147/runtimex/internal/adapters/whatsapp"
	"github.com/chrisokeke147/runtimex/internal/core/decision"
	"github.com/chrisokeke147/runtimex/internal/enforcement/approvals"
)

// Fictional numbers (NANP 555-01xx). The same subject id exists in two tenants
// with different contacts, so a resolver that ignored tenancy would be caught.
const (
	driverContact      = "+12025550183"
	otherTenantContact = "+12025550199"
)

// addressedTransport records who each message went to.
type addressedTransport struct {
	mu sync.Mutex
	to []string
}

func (a *addressedTransport) Send(_ context.Context, to, _ string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.to = append(a.to, to)
	return nil
}

func (a *addressedTransport) recipients() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.to...)
}

// The production wiring: the approval code for a driver's withdrawal goes to
// the contact the identity directory holds for that driver, in that tenant.
// Nothing in the request names a number, so a compromised agent has no way to
// route the code to itself.
func TestApprovalCodeGoesToDirectoryContact(t *testing.T) {
	e := newEnv(t)
	transport := &addressedTransport{}
	channel := whatsapp.New(transport, whatsapp.DirectoryNumbers{Dir: e.dir})
	mgr, err := approvals.New(approvals.Options{Recorder: e.approvals})
	if err != nil {
		t.Fatal(err)
	}
	mgr.Register(channel)

	ac := e.contract(t, agentKey, driverID, "withdraw", `{"amount_minor":24000000,"currency":"NGN"}`)
	out := e.decide(t, ac)
	if out.Decision.Verdict != decision.VerdictRequireApproval {
		t.Fatalf("verdict = %s, want REQUIRE_APPROVAL", out.Decision.Verdict)
	}
	if _, err := mgr.Open(context.Background(), out.Decision, "Withdraw"); err != nil {
		t.Fatalf("Open: %v", err)
	}

	got := transport.recipients()
	if len(got) != 1 || got[0] != driverContact {
		t.Fatalf("code sent to %v, want exactly [%s]", got, driverContact)
	}
	for _, n := range got {
		if n == otherTenantContact {
			t.Fatal("code sent to another tenant's subject with the same id")
		}
	}
}

// A subject RuntimeX cannot vouch for yields no delivery: there is no verified
// person to confirm, so the approval can never be granted.
func TestUnverifiedSubjectGetsNoApprovalCode(t *testing.T) {
	e := newEnv(t)
	transport := &addressedTransport{}
	channel := whatsapp.New(transport, whatsapp.DirectoryNumbers{Dir: e.dir})
	mgr, _ := approvals.New(approvals.Options{Recorder: e.approvals})
	mgr.Register(channel)

	// Forge a REQUIRE_APPROVAL decision for an unverified principal; the PDP
	// itself would deny this principal outright, so this exercises the channel's
	// own defence rather than relying on the policy.
	d := e.decide(t, e.contract(t, agentKey, driverID, "withdraw", `{"amount_minor":24000000}`)).Decision
	d.Principal.AssertionSource = "caller_asserted"
	if _, err := mgr.Open(context.Background(), d, "Withdraw"); err == nil {
		t.Fatal("an approval was opened for an unverified subject")
	}
	if got := transport.recipients(); len(got) != 0 {
		t.Fatalf("a code was sent for an unverified subject: %v", got)
	}
}
