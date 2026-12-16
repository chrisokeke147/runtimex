// Package credentials issues capabilities for authorized actions.
//
// # The gap this package names
//
// RuntimeX is only a real enforcement boundary when the agent cannot reach the
// downstream system without it. If the agent holds its own long-lived
// credentials, it can skip RuntimeX entirely and no amount of policy
// correctness changes that.
//
// P0 ships Passthrough, which returns the ambient credential. That makes
// RuntimeX an advisory decision service for any tool the agent is already
// credentialed for. This is stated plainly in docs/security.md and in the
// release notes, and no demo or dashboard may claim RuntimeX "prevents" an
// action class that a directly-credentialed agent could still reach.
//
// # Why the interface looks like this now
//
// The signature is shaped for the end state, not for passthrough. Issue takes
// the decision that authorized the action and returns a capability bound to
// that decision, scoped down from the ActionContract, with a deadline.
// Passthrough satisfies that contract by ignoring the narrowing. When brokering
// lands, only this package changes: call sites, the PDP, and the gateway are
// already written against the enforcing shape.
//
// Binding a capability to a decision id is the property that matters. A
// credential that is not bound to a specific authorized action is a standing
// grant wearing a short expiry.
package credentials

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/decision"
)

// ErrNotBrokered reports that no brokered credential exists for a tool, and the
// caller is relying on whatever ambient credential it already holds.
var ErrNotBrokered = errors.New("credentials: no brokered capability; caller is using an ambient credential")

// Capability is a short-lived, decision-bound authorization to invoke one
// operation.
type Capability struct {
	// DecisionID binds this capability to the exact decision that authorized
	// it. A capability presented for any other action is invalid.
	DecisionID string

	// Scope names the single operation this capability covers, as
	// "tool.operation".
	Scope string

	// Token is the material presented downstream. Empty under Passthrough,
	// where the caller uses its ambient credential.
	Token string

	// NotAfter bounds the capability's life. Always set, including under
	// Passthrough, so callers cannot come to depend on an unbounded value.
	NotAfter time.Time

	// Brokered reports whether RuntimeX actually issued the credential. False
	// means RuntimeX is advisory for this call, and callers that need to state
	// a security property must check it rather than assume.
	Brokered bool
}

// Valid reports whether the capability may still be used for a given decision.
func (c Capability) Valid(decisionID string, now time.Time) bool {
	return c.DecisionID == decisionID && now.Before(c.NotAfter)
}

// Broker issues capabilities for authorized actions.
type Broker interface {
	// Issue returns a capability for an authorized decision.
	//
	// It must refuse any decision that does not permit execution: issuing a
	// credential for a denied or pending action would hand out exactly the
	// thing the verdict withheld.
	Issue(ctx context.Context, d decision.Decision, ttl time.Duration) (Capability, error)
}

// Passthrough is the P0 broker. It issues no credential material.
//
// It still refuses denied and pending decisions and still binds and bounds what
// it returns, so the call-site contract is identical to the enforcing broker
// that replaces it.
type Passthrough struct{}

// Issue implements Broker.
func (Passthrough) Issue(_ context.Context, d decision.Decision, ttl time.Duration) (Capability, error) {
	if !d.Verdict.PermitsExecution() {
		return Capability{}, fmt.Errorf(
			"credentials: refusing to issue a capability for a %s decision", d.Verdict)
	}
	if ttl <= 0 {
		return Capability{}, errors.New("credentials: ttl must be positive")
	}
	return Capability{
		DecisionID: d.ID,
		Scope:      d.Qualified(),
		NotAfter:   d.DecidedAt.Add(ttl),
		Brokered:   false,
	}, nil
}

// EnforcingBroker issues real, decision-bound downstream credentials.
//
// This is the broker that makes RuntimeX an enforcement boundary rather than an
// advisory service — but only for enrolled tools. An enrolled tool's secret
// lives in the Store and never in the agent, so a DENY leaves the agent with
// nothing to fall back on. For an unenrolled tool the broker returns
// ErrNotBrokered, and the caller is on the advisory path.
//
// The security property depends entirely on the deployment having moved the
// downstream secret into the Store and removed it from the agent. RuntimeX
// cannot verify the second half, which is why onboarding calls a leftover
// bypass credential the #1 deployment mistake.
type EnforcingBroker struct {
	Store Store
}

// Issue implements Broker.
func (b EnforcingBroker) Issue(_ context.Context, d decision.Decision, ttl time.Duration) (Capability, error) {
	if !d.Verdict.PermitsExecution() {
		// The withholding property: a denied or pending decision yields no
		// capability, so an agent with no ambient credential cannot proceed.
		return Capability{}, fmt.Errorf(
			"credentials: refusing to issue a capability for a %s decision", d.Verdict)
	}
	if ttl <= 0 {
		return Capability{}, errors.New("credentials: ttl must be positive")
	}
	if b.Store == nil {
		return Capability{}, errors.New("credentials: enforcing broker has no secret store")
	}

	secret, err := b.Store.Secret(d.Tenant, d.ToolName)
	if err != nil {
		// Not enrolled: RuntimeX holds no secret for this tool. This is not an
		// error the caller should swallow silently for an enrolled tool, so it
		// is returned rather than degraded here; the execute path decides
		// whether an unenrolled tool may fall back to ambient credentials.
		return Capability{}, ErrNotBrokered
	}

	return Capability{
		DecisionID: d.ID,
		Scope:      d.Qualified(),
		Token:      secret,
		NotAfter:   d.DecidedAt.Add(ttl),
		Brokered:   true,
	}, nil
}
