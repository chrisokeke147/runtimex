package decision

import "fmt"

// Verdict is the authorization outcome. Policy produces it; nothing else does.
type Verdict string

const (
	// VerdictAllow: the action may proceed as submitted.
	VerdictAllow Verdict = "ALLOW"

	// VerdictDeny: the action must not proceed.
	VerdictDeny Verdict = "DENY"

	// VerdictRequireApproval: the action must not proceed until a human (or
	// another out-of-band authority) approves it. This is not a soft deny: the
	// action stays blocked until approval arrives, and it is denied if approval
	// times out.
	VerdictRequireApproval Verdict = "REQUIRE_APPROVAL"

	// VerdictAllowWithObligations: the action may proceed only once the listed
	// obligations have been applied to it.
	VerdictAllowWithObligations Verdict = "ALLOW_WITH_OBLIGATIONS"
)

// Valid reports whether v is a known verdict.
func (v Verdict) Valid() bool {
	switch v {
	case VerdictAllow, VerdictDeny, VerdictRequireApproval, VerdictAllowWithObligations:
		return true
	}
	return false
}

// PermitsExecution reports whether the action may execute right now.
//
// REQUIRE_APPROVAL returns false: the pending state is a block, and any call
// site that treats "not denied" as "may proceed" would turn approval into a
// suggestion. There is deliberately no IsDenied helper, so callers must ask the
// positive question.
func (v Verdict) PermitsExecution() bool {
	return v == VerdictAllow || v == VerdictAllowWithObligations
}

// RequiresObligations reports whether obligations must be applied first.
func (v Verdict) RequiresObligations() bool { return v == VerdictAllowWithObligations }

// Pending reports whether the outcome awaits an out-of-band authority.
func (v Verdict) Pending() bool { return v == VerdictRequireApproval }

func (v Verdict) String() string { return string(v) }

// ParseVerdict converts a stored string back into a Verdict.
func ParseVerdict(s string) (Verdict, error) {
	v := Verdict(s)
	if !v.Valid() {
		return "", fmt.Errorf("decision: unknown verdict %q", s)
	}
	return v, nil
}
