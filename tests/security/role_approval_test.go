package security_test

import (
	"context"
	"regexp"
	"sync"
	"testing"

	"github.com/chrisokeke147/runtimex/internal/adapters/whatsapp"
	"github.com/chrisokeke147/runtimex/internal/core/decision"
	"github.com/chrisokeke147/runtimex/internal/enforcement/approvals"
	"github.com/chrisokeke147/runtimex/internal/enforcement/identity"
)

type inbox struct {
	mu   sync.Mutex
	msgs map[string]string
}

func (i *inbox) Send(_ context.Context, to, body string) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.msgs == nil {
		i.msgs = map[string]string{}
	}
	i.msgs[to] = body
	return nil
}

func (i *inbox) get(to string) (string, bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	b, ok := i.msgs[to]
	return b, ok
}

var roleOTP = regexp.MustCompile(`code (\d{6})`)

// requireFinance rewrites a REQUIRE_APPROVAL decision's approvers, the way a
// policy with `approvers: ["role:finance"]` would produce it.
func requireFinance(d decision.Decision) decision.Decision {
	obs := append([]decision.Obligation(nil), d.Obligations...)
	for i := range obs {
		if obs[i].Approval != nil {
			a := *obs[i].Approval
			a.Approvers = []string{"role:finance"}
			obs[i].Approval = &a
		}
	}
	d.Obligations = obs
	return d
}

// A driver's withdrawal requiring finance sign-off: a finance member approves
// from their own phone, the approval is recorded, and re-evaluation allows it.
// The driver — who is not in finance — never receives a code.
func TestRoleApprovalLoopEndToEnd(t *testing.T) {
	e := newEnv(t)
	const finAlice, finBob = "+12025550101", "+12025550102"
	must(t, e.dir.AddSubject(tenantTry, identity.Subject{ID: "fin_alice", Type: "user", Role: "finance", Contact: finAlice}))
	must(t, e.dir.AddSubject(tenantTry, identity.Subject{ID: "fin_bob", Type: "user", Role: "finance", Contact: finBob}))

	box := &inbox{}
	channel := whatsapp.New(box, whatsapp.DirectoryNumbers{Dir: e.dir})
	mgr, err := approvals.New(approvals.Options{Recorder: e.approvals})
	must(t, err)
	mgr.Register(channel)

	const params = `{"amount_minor":24000000,"currency":"NGN"}`
	ac := e.contract(t, agentKey, driverID, "withdraw", params)
	first := e.decide(t, ac)
	if first.Decision.Verdict != decision.VerdictRequireApproval {
		t.Fatalf("verdict = %s, want REQUIRE_APPROVAL", first.Decision.Verdict)
	}

	req, err := mgr.Open(context.Background(), requireFinance(first.Decision), "Withdraw 240,000.00 NGN")
	must(t, err)

	if _, ok := box.get(driverContact); ok {
		t.Fatal("the requesting driver received a finance approval code")
	}
	bobMsg, ok := box.get(finBob)
	if !ok {
		t.Fatal("finance member Bob received no code")
	}
	bobCode := roleOTP.FindStringSubmatch(bobMsg)[1]

	// Alice cannot use Bob's code.
	if id, d, matched := channel.VerifyInbound(finAlice, bobCode); matched && d.Authorized {
		t.Fatalf("Bob's code was accepted from Alice's number (request %s)", id)
	}
	if e.approvals.Granted(ac.Tenant, ac.ParametersHash) {
		t.Fatal("an approval was recorded from the wrong approver")
	}

	// Bob approves from his own phone.
	id, d, matched := channel.VerifyInbound("whatsapp:"+finBob, "ok "+bobCode)
	if !matched || !d.Authorized || id != req.ID {
		t.Fatalf("Bob's reply: matched=%v authorized=%v id=%s want %s", matched, d.Authorized, id, req.ID)
	}
	must(t, mgr.Respond(id, d))
	if !e.approvals.Granted(ac.Tenant, ac.ParametersHash) {
		t.Fatal("finance approval was not recorded")
	}

	// A second approver replying afterwards records nothing new.
	aliceCode := roleOTP.FindStringSubmatch(mustGet(t, box, finAlice))[1]
	if id2, d2, _ := channel.VerifyInbound(finAlice, aliceCode); d2.Authorized {
		if err := mgr.Respond(id2, d2); err == nil {
			t.Error("a second approval resolved an already-closed request")
		}
	}

	second := e.decide(t, e.contract(t, agentKey, driverID, "withdraw", params))
	if !second.Decision.PermitsExecution() {
		t.Fatalf("after finance approval: verdict = %s", second.Decision.Verdict)
	}
	e.verifyChain()
}

func mustGet(t *testing.T, b *inbox, to string) string {
	t.Helper()
	m, ok := b.get(to)
	if !ok {
		t.Fatalf("no message to %s", to)
	}
	return m
}
