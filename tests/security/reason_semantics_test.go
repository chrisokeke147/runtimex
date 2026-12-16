package security_test

import (
	"testing"

	"github.com/chrisokeke147/runtimex/internal/core/decision"
)

// When no policy rule matches, the capability grant decides. The reason code
// recorded must say so — never claim a "deny" on an action that was allowed,
// or the evidence log misleads whoever audits it.
func TestNoMatchReasonDescribesTheGrantDecision(t *testing.T) {
	e := newEnv(t)
	out := e.decide(t, e.contract(t, agentKey, driverID, "balance", `{}`))
	if !out.Decision.PermitsExecution() {
		t.Fatalf("balance verdict = %s, want a permit", out.Decision.Verdict)
	}
	found := false
	for _, r := range out.Decision.Reasons {
		if r.Code == decision.ReasonPolicyNoMatch {
			found = true
		}
		if string(r.Code) == "POLICY.NO_MATCH_DEFAULT_DENY" {
			t.Fatal("an allowed decision carries a reason code claiming default deny")
		}
	}
	if !found {
		t.Fatalf("reasons %v: want %s", out.Decision.ReasonCodes(), decision.ReasonPolicyNoMatch)
	}
	if decision.ReasonPolicyNoMatch != "POLICY.NO_MATCH_GRANT_PERMITS" {
		t.Fatal("the reason code contract changed")
	}
}
