package decision

import (
	"strings"
	"testing"
)

func TestApproverSelectorGrammar(t *testing.T) {
	for _, ok := range []string{"subject:self", "role:finance", "role:finance-manager", "role:ops.oncall", "role:L2_support"} {
		if !ValidApproverSelector(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"subject:me", "role:", "role finance", "role:-x", "role:a b", "finance", "user:123", "role:" + strings.Repeat("x", 65)} {
		if ValidApproverSelector(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

// A typo'd selector must fail when the requirement is validated — at policy
// load — rather than compile into an approval nobody can ever grant.
func TestApprovalRequirementRejectsUnknownSelector(t *testing.T) {
	a := ApprovalRequirement{Approvers: []string{"role finance"}, Channel: "whatsapp", Timeout: 1, OnTimeout: OnTimeoutDeny}
	if err := a.Validate(); err == nil {
		t.Fatal("an unresolvable selector passed validation")
	}
}
