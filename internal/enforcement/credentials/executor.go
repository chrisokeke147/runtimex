package credentials

import (
	"context"
	"errors"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/actioncontract"
	"github.com/chrisokeke147/runtimex/internal/core/decision"
)

// ErrCapabilityInvalid reports that a capability was presented for the wrong
// decision or after it expired.
var ErrCapabilityInvalid = errors.New("credentials: capability is not valid for this action")

// Upstream performs the actual downstream call with a brokered credential.
//
// It exists so the enforcement boundary is testable without a live payment rail:
// a test Upstream asserts that the credential it receives is the brokered one
// and that it never sees an agent-supplied key. Production implementations are
// per-tool adapters (an HTTP client for a REST rail, an SDK wrapper for a cloud
// API) and live in internal/adapters, never in the enforcement core.
type Upstream interface {
	// Call invokes the operation described by the contract, authenticating with
	// the brokered credential. It must not accept a credential from any other
	// source.
	Call(ctx context.Context, ac actioncontract.ActionContract, cred string) (Result, error)
}

// Result is the downstream response.
//
// The body is opaque bytes; RuntimeX inspects it (secrets, PII) before it
// reaches the agent, but that inspection is a later increment and is not
// performed here.
type Result struct {
	Status int
	Body   []byte
}

// Execute brokers a credential for an authorized decision and performs the call.
//
// This is the function that makes the enforcement claim real. The credential is
// obtained here, from the broker, bound to this decision, and handed straight to
// the upstream. It is never returned to the caller and never logged.
//
// `forwarded` is the contract as it will actually be sent downstream — after
// obligations such as redaction and capping have been applied. Its parameter
// hash therefore legitimately differs from the decision's, which attests to the
// original payload; the two are tied by the shared contract ID, not by the
// parameters. The decision and forwarded contract must originate from one
// atomic server-side operation, which is how the gateway calls this.
//
// Execute does not evaluate policy. It re-checks the verdict as a guard, not as
// the authority: a non-permitting decision never reaches a brokered credential.
func Execute(
	ctx context.Context,
	broker Broker,
	up Upstream,
	forwarded actioncontract.ActionContract,
	d decision.Decision,
	ttl time.Duration,
) (Result, Capability, error) {
	if !d.Verdict.PermitsExecution() {
		return Result{}, Capability{}, errors.New("credentials: execute called on a non-permitting decision")
	}
	if forwarded.ID != d.ContractID {
		return Result{}, Capability{}, errors.New("credentials: forwarded contract is not the one that was authorized")
	}

	cap, err := broker.Issue(ctx, d, ttl)
	if err != nil {
		return Result{}, Capability{}, err
	}
	if !cap.Valid(d.ID, time.Now()) {
		return Result{}, Capability{}, ErrCapabilityInvalid
	}

	res, err := up.Call(ctx, forwarded, cap.Token)
	if err != nil {
		return Result{}, cap, err
	}
	return res, cap, nil
}
