package actioncontract

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/core/tool"
)

// MaxTTL bounds how long an ActionContract remains valid.
//
// The window is a replay window: anyone who captures a contract can resubmit it
// until it expires. Fifteen minutes is long enough to survive a slow approval
// round trip and short enough that a leaked contract is not a durable
// capability.
const MaxTTL = 15 * time.Minute

// MinNonceLength is the shortest accepted nonce, in characters.
//
// 16 characters of a base32/hex alphabet is ~80 bits, which makes collision
// between concurrent contracts negligible and guessing impractical.
const MinNonceLength = 16

// ErrExpired reports that a contract's validity window has closed.
var ErrExpired = errors.New("actioncontract: expired")

// ID identifies one attempted action.
type ID string

// Resource names the thing being acted upon: an account, a table, a bucket, a
// file. It is the "against what" half of the authorization question, and it is
// what stops a policy from being satisfied by an operation aimed at the wrong
// target.
type Resource struct {
	Type string // "wallet", "database", "bucket"
	ID   string // "wallet-083"
}

// String renders the resource in "type:id" form.
func (r Resource) String() string {
	if r.Type == "" && r.ID == "" {
		return ""
	}
	return r.Type + ":" + r.ID
}

// IsZero reports whether no resource was named.
func (r Resource) IsZero() bool { return r.Type == "" && r.ID == "" }

// Source records where one piece of the agent's context came from.
type Source struct {
	URI  string // "https://…", "email:message-id", "whatsapp:voice"
	Kind string // "web", "email", "rag", "tool_result", "user_message"

	// ContentHash is the hex SHA-256 of the content this source contributed.
	// Recorded instead of the content itself so evidence can prove what was
	// ingested without retaining it.
	ContentHash string

	// Untrusted marks content that an attacker could have authored. Anything
	// reaching the agent from outside the operator's control is untrusted:
	// fetched pages, inbound email, RAG chunks, tool results, and inbound
	// customer messages.
	Untrusted bool
}

// Context carries what surrounded the action, as opposed to the action itself.
type Context struct {
	// Provenance lists the context sources that fed this action.
	Provenance []Source

	// Environment is the deployment stage: "production", "staging", "dev".
	Environment string
}

// HasUntrustedContent reports whether any context source is attacker-reachable.
//
// This is the predicate behind the single highest-value policy rule RuntimeX
// ships: a consequential action triggered by untrusted content requires human
// approval. It is derived rather than caller-asserted, so a caller cannot clear
// the flag by omitting it.
func (c Context) HasUntrustedContent() bool {
	for _, s := range c.Provenance {
		if s.Untrusted {
			return true
		}
	}
	return false
}

// UntrustedSources returns the subset of provenance that is attacker-reachable,
// so a denial can say which input caused it.
func (c Context) UntrustedSources() []Source {
	var out []Source
	for _, s := range c.Provenance {
		if s.Untrusted {
			out = append(out, s)
		}
	}
	return out
}

// ActionContract is the normalized description of one attempted action.
//
// Construct it with New, which computes and binds ParametersHash. Constructing
// the struct literally is possible but leaves the hash unset, and Validate will
// reject it.
type ActionContract struct {
	ID     ID
	Tenant principal.TenantID

	Principal principal.Principal

	// What is being attempted.
	Tool      tool.ID
	ToolName  string
	Operation string
	Resource  Resource

	Parameters Parameters

	// ParametersHash is the hex SHA-256 of the canonical parameters. Computed
	// by New and verified by Validate; never accepted from a caller.
	ParametersHash string

	// Destination is the network egress target, when the operation leaves the
	// trust boundary. Empty for purely internal operations.
	Destination string

	// DataClassification lists the data classes RuntimeX detected in the
	// parameters ("pii.national_id", "secret.cloud_key"). Populated by the
	// inspection stage; empty at construction.
	DataClassification []string

	Context Context

	RequestedAt time.Time
	ExpiresAt   time.Time

	// Nonce makes the contract single-use. Enforced by a replay cache at the
	// enforcement layer; this package only guarantees one is present.
	Nonce string

	// CorrelationID ties this action to the surrounding request or agent run.
	CorrelationID string
}

// New builds a validated ActionContract and binds its parameter hash.
func New(
	id ID,
	p principal.Principal,
	toolID tool.ID,
	toolName string,
	operation string,
	resource Resource,
	params Parameters,
	requestedAt time.Time,
	ttl time.Duration,
	nonce string,
) (ActionContract, error) {
	h, err := params.Hash()
	if err != nil {
		return ActionContract{}, err
	}
	ac := ActionContract{
		ID:             id,
		Tenant:         p.Tenant,
		Principal:      p,
		Tool:           toolID,
		ToolName:       toolName,
		Operation:      operation,
		Resource:       resource,
		Parameters:     params,
		ParametersHash: h,
		RequestedAt:    requestedAt.UTC(),
		ExpiresAt:      requestedAt.UTC().Add(ttl),
		Nonce:          nonce,
	}
	if err := ac.Validate(); err != nil {
		return ActionContract{}, err
	}
	return ac, nil
}

// Qualified returns the "tool.operation" name policies match on.
func (a ActionContract) Qualified() string {
	return a.ToolName + "." + a.Operation
}

// IsExpired reports whether the contract's window has closed as of now.
func (a ActionContract) IsExpired(now time.Time) bool {
	return !now.Before(a.ExpiresAt)
}

// CheckFresh reports ErrExpired if the contract is no longer valid.
//
// Separate from Validate because expiry is time-dependent: a contract that was
// structurally valid a moment ago is still structurally valid now, but it may
// no longer be usable. Callers check freshness at the point of decision.
func (a ActionContract) CheckFresh(now time.Time) error {
	if a.IsExpired(now) {
		return fmt.Errorf("%w: expired at %s, now %s",
			ErrExpired, a.ExpiresAt.Format(time.RFC3339Nano), now.UTC().Format(time.RFC3339Nano))
	}
	return nil
}

// VerifyParametersHash recomputes the parameter hash and compares it to the
// bound value.
//
// Called before evaluation and again before execution. If parameters were
// mutated after authorization, this is what catches it.
func (a ActionContract) VerifyParametersHash() error {
	got, err := a.Parameters.Hash()
	if err != nil {
		return err
	}
	if got != a.ParametersHash {
		return fmt.Errorf("actioncontract: parameter hash mismatch: bound %s, computed %s",
			a.ParametersHash, got)
	}
	return nil
}

// Validate reports whether the contract is structurally usable.
//
// It does not check expiry (see CheckFresh) and does not check whether the
// principal was verified (that is a policy decision, not a structural one).
func (a ActionContract) Validate() error {
	if strings.TrimSpace(string(a.ID)) == "" {
		return fmt.Errorf("actioncontract: id is required")
	}
	if err := a.Principal.Validate(); err != nil {
		return fmt.Errorf("actioncontract: %w", err)
	}
	// The tenant is duplicated for query convenience; a mismatch means two
	// different tenants are being described by one contract, which must never
	// reach a policy.
	if a.Tenant != a.Principal.Tenant {
		return fmt.Errorf("actioncontract: tenant %q does not match principal tenant %q",
			a.Tenant, a.Principal.Tenant)
	}
	if strings.TrimSpace(string(a.Tool)) == "" {
		return fmt.Errorf("actioncontract: tool id is required")
	}
	if strings.TrimSpace(a.ToolName) == "" {
		return fmt.Errorf("actioncontract: tool name is required")
	}
	if strings.TrimSpace(a.Operation) == "" {
		return fmt.Errorf("actioncontract: operation is required")
	}
	if strings.TrimSpace(a.ParametersHash) == "" {
		return fmt.Errorf("actioncontract: parameters hash is required (construct with New)")
	}
	if err := a.VerifyParametersHash(); err != nil {
		return err
	}
	if len(a.Nonce) < MinNonceLength {
		return fmt.Errorf("actioncontract: nonce must be at least %d characters, got %d",
			MinNonceLength, len(a.Nonce))
	}
	if a.RequestedAt.IsZero() {
		return fmt.Errorf("actioncontract: requested_at is required")
	}
	if a.ExpiresAt.IsZero() {
		return fmt.Errorf("actioncontract: expires_at is required")
	}
	if !a.ExpiresAt.After(a.RequestedAt) {
		return fmt.Errorf("actioncontract: expires_at (%s) must be after requested_at (%s)",
			a.ExpiresAt.Format(time.RFC3339Nano), a.RequestedAt.Format(time.RFC3339Nano))
	}
	if ttl := a.ExpiresAt.Sub(a.RequestedAt); ttl > MaxTTL {
		return fmt.Errorf("actioncontract: ttl %s exceeds maximum %s", ttl, MaxTTL)
	}
	for i, s := range a.Context.Provenance {
		if strings.TrimSpace(s.Kind) == "" {
			return fmt.Errorf("actioncontract: provenance[%d] has no kind", i)
		}
	}
	return nil
}
