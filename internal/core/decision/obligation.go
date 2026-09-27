package decision

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// ObligationKind names a modification that must be applied before an action
// executes.
//
// Only kinds RuntimeX actually enforces are declared. A policy referencing an
// undeclared kind fails to compile rather than being silently ignored — a
// silently dropped obligation is a security control that appears to exist and
// does not.
type ObligationKind string

const (
	// ObligationRedact removes values at the given parameter paths before the
	// action is forwarded.
	ObligationRedact ObligationKind = "redact"

	// ObligationConstrainParameter caps a numeric parameter at a maximum.
	ObligationConstrainParameter ObligationKind = "constrain_parameter"

	// ObligationRequireApproval carries the terms of a required approval. It
	// accompanies VerdictRequireApproval rather than replacing it, so the
	// verdict alone is enough to block and the obligation says how to unblock.
	ObligationRequireApproval ObligationKind = "require_approval"
)

// Valid reports whether k is an implemented obligation kind.
func (k ObligationKind) Valid() bool {
	switch k {
	case ObligationRedact, ObligationConstrainParameter, ObligationRequireApproval:
		return true
	}
	return false
}

// OnTimeout is what happens when an approval window closes unanswered.
type OnTimeout string

const (
	// OnTimeoutDeny is the only safe default: an unanswered approval is a
	// refusal. There is deliberately no OnTimeoutAllow — a timeout that grants
	// permission converts an approval gate into a delay, and an attacker only
	// has to wait.
	OnTimeoutDeny OnTimeout = "deny"
)

// ApprovalRequirement describes who must approve and under what terms.
type ApprovalRequirement struct {
	// Approvers are selectors such as "role:finance-manager" or "subject:self".
	Approvers []string

	// Channel names the delivery adapter ("webhook", "slack", "whatsapp").
	// RuntimeX core is channel-agnostic; this is a lookup key, not behaviour.
	Channel string

	Timeout   time.Duration
	OnTimeout OnTimeout

	// RequireReauth demands the approver re-authenticate rather than clicking
	// through an existing session, which is what makes approval evidence worth
	// anything in a dispute.
	RequireReauth bool
}

// Validate reports whether the approval requirement is usable.
// Approver selectors. A selector names who may approve, never how to reach
// them: contacts are resolved server-side by the approval channel.
const (
	// ApproverSelf: the subject the action is for confirms it themselves.
	ApproverSelf = "subject:self"
	// ApproverRolePrefix: "role:<name>" — any member of the tenant's role, never
	// the requester themselves (separation of duties).
	ApproverRolePrefix = "role:"
)

var roleName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// ValidApproverSelector reports whether s is a selector RuntimeX can resolve.
// Rejecting anything else at policy load means a typo ("role finance",
// "subject:me") fails loudly instead of compiling into an approval nobody can
// ever grant.
func ValidApproverSelector(s string) bool {
	if s == ApproverSelf {
		return true
	}
	name, ok := strings.CutPrefix(s, ApproverRolePrefix)
	return ok && roleName.MatchString(name)
}

func (a ApprovalRequirement) Validate() error {
	if len(a.Approvers) == 0 {
		return fmt.Errorf("decision: approval requires at least one approver selector")
	}
	for i, s := range a.Approvers {
		if strings.TrimSpace(s) == "" {
			return fmt.Errorf("decision: approver selector [%d] is empty", i)
		}
		if !ValidApproverSelector(s) {
			return fmt.Errorf("decision: approver selector %q is not %q or %q", s, ApproverSelf, ApproverRolePrefix+"<name>")
		}
	}
	if strings.TrimSpace(a.Channel) == "" {
		return fmt.Errorf("decision: approval requires a channel")
	}
	if a.Timeout <= 0 {
		return fmt.Errorf("decision: approval timeout must be positive, got %s", a.Timeout)
	}
	if a.OnTimeout != OnTimeoutDeny {
		return fmt.Errorf("decision: approval on_timeout must be %q, got %q", OnTimeoutDeny, a.OnTimeout)
	}
	return nil
}

// Obligation is a modification that must be applied before execution.
type Obligation struct {
	Kind ObligationKind

	// Paths are parameter paths for ObligationRedact, in dotted form
	// ("params.account_number").
	Paths []string

	// Path and Max carry ObligationConstrainParameter. Max is expressed in the
	// parameter's own units (minor currency units for amounts) and is an
	// integer, because floating point has no place in a monetary ceiling.
	Path string
	Max  int64

	// Approval carries ObligationRequireApproval.
	Approval *ApprovalRequirement

	// Reason explains the obligation to an operator reading the decision.
	Reason string
}

// Validate reports whether the obligation is well formed for its kind.
func (o Obligation) Validate() error {
	if !o.Kind.Valid() {
		return fmt.Errorf("decision: unknown obligation kind %q", o.Kind)
	}
	switch o.Kind {
	case ObligationRedact:
		if len(o.Paths) == 0 {
			return fmt.Errorf("decision: redact obligation requires at least one path")
		}
		for i, p := range o.Paths {
			if strings.TrimSpace(p) == "" {
				return fmt.Errorf("decision: redact path [%d] is empty", i)
			}
		}
	case ObligationConstrainParameter:
		if strings.TrimSpace(o.Path) == "" {
			return fmt.Errorf("decision: constrain obligation requires a path")
		}
		if o.Max < 0 {
			return fmt.Errorf("decision: constrain obligation max must not be negative, got %d", o.Max)
		}
	case ObligationRequireApproval:
		if o.Approval == nil {
			return fmt.Errorf("decision: require_approval obligation carries no approval requirement")
		}
		if err := o.Approval.Validate(); err != nil {
			return err
		}
	}
	return nil
}
