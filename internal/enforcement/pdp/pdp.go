// Package pdp is the RuntimeX Policy Decision Point.
//
// It runs the enforcement pipeline in one place so that the order of the gates
// is stated once and cannot drift between integration surfaces. The SDK, the
// gateway, and any future adapter all call Decide.
//
// # Order of the gates, and why
//
//  1. Contract structure and parameter-hash integrity
//  2. Freshness (expiry)
//  3. Nonce replay
//  4. Tool resolution: registered, not quarantined, manifest intact,
//     operation exists, capability granted   <- deny-by-default lives here
//  5. Risk signals (deterministic)
//  6. Policy evaluation                       <- the authority
//  7. Evidence: durably recorded before execution is permitted
//
// Integrity comes before everything because a contract whose parameters no
// longer match its hash describes an action nobody authorized. Replay comes
// before tool resolution so a replayed request is rejected on its own terms
// rather than incidentally. Capability comes before policy because "may this
// agent ever do this" is a different question from "under these conditions,
// what happens", and answering them in one place would make both harder to
// audit.
//
// # Security boundary
//
// Evidence is written before Decide returns a permitting verdict. A caller that
// executes only on a permitting verdict therefore cannot execute an action
// whose record was lost, which is the property that makes the audit trail worth
// anything after a crash.
//
// When RuntimeX cannot reach a decision, consequential operations fail closed
// and everything else fails open with a recorded reason. The classification is
// declared on the operation, not guessed at request time.
package pdp

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/actioncontract"
	"github.com/chrisokeke147/runtimex/internal/core/decision"
	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/core/tool"
	"github.com/chrisokeke147/runtimex/internal/enforcement/evidence"
	"github.com/chrisokeke147/runtimex/internal/enforcement/policy"
	"github.com/chrisokeke147/runtimex/internal/enforcement/risk"
	"github.com/chrisokeke147/runtimex/internal/enforcement/tools"
)

// EngineVersion identifies the evaluator in every decision it produces, so a
// stored decision can be reproduced against the code that made it.
const EngineVersion = "0.1.0"

// ApprovalStore reports whether an approval has been recorded for an action.
//
// The PDP asks; it never accepts an approval claim from the caller. An agent
// that could assert its own approval would make the whole gate decorative.
type ApprovalStore interface {
	// Granted reports whether a completed approval exists for this tenant and
	// parameter hash. Keying on the parameter hash rather than the action means
	// approval for a small transfer cannot be replayed onto a large one.
	Granted(tenant principal.TenantID, parametersHash string) bool
}

// ReplayCache enforces single use of a contract nonce.
type ReplayCache interface {
	// Seen records the nonce and reports whether it had already been used.
	Seen(tenant principal.TenantID, nonce string, expiry time.Time) bool
}

// IDGenerator produces decision identifiers.
type IDGenerator func() string

// Inspector classifies parameters, populating the data classifications that
// policy and risk depend on. The PDP runs it before evaluation, so a caller can
// never assert its own classifications.
type Inspector interface {
	Classifications(p actioncontract.Parameters) []string
}

// SessionTaint reports whether a session or subject has read content flagged as
// a likely prompt injection (see internal/enforcement/taint). The PDP only
// reads a stored flag here — detection happened earlier, out of the decision
// path — so no model is ever consulted while authorizing.
type SessionTaint interface {
	Tainted(tenant principal.TenantID, session, subject string) ([]string, bool)
}

// taintSourceKind marks the provenance entry a session taint adds.
const taintSourceKind = "runtimex.inspection"

// PDP evaluates action contracts.
type PDP struct {
	registry  *tools.Registry
	engine    *policy.Engine
	evidence  *evidence.Writer
	approvals ApprovalStore
	replay    ReplayCache
	inspector Inspector
	taint     SessionTaint
	newID     IDGenerator
	now       func() time.Time
}

// Options configures a PDP. Registry, Engine and Evidence are required.
type Options struct {
	Registry  *tools.Registry
	Engine    *policy.Engine
	Evidence  *evidence.Writer
	Approvals ApprovalStore
	Replay    ReplayCache
	Inspector Inspector
	Taint     SessionTaint
	NewID     IDGenerator
	Now       func() time.Time
}

// New builds a PDP.
func New(o Options) (*PDP, error) {
	if o.Registry == nil {
		return nil, errors.New("pdp: registry is required")
	}
	if o.Engine == nil {
		return nil, errors.New("pdp: policy engine is required")
	}
	if o.Evidence == nil {
		// Without an evidence writer there is no proof, and a decision nobody
		// can prove is not what this product sells.
		return nil, errors.New("pdp: evidence writer is required")
	}
	p := &PDP{
		registry:  o.Registry,
		engine:    o.Engine,
		evidence:  o.Evidence,
		approvals: o.Approvals,
		replay:    o.Replay,
		inspector: o.Inspector,
		taint:     o.Taint,
		newID:     o.NewID,
		now:       o.Now,
	}
	if p.approvals == nil {
		p.approvals = noApprovals{}
	}
	if p.replay == nil {
		p.replay = NewMemoryReplayCache()
	}
	if p.newID == nil {
		p.newID = defaultID
	}
	if p.now == nil {
		p.now = time.Now
	}
	return p, nil
}

// Outcome is a decision plus the record that proves it.
type Outcome struct {
	Decision decision.Decision
	Record   evidence.Record
}

// Decide runs the pipeline for one action contract.
//
// An error return means RuntimeX could not produce a decision at all. Callers
// must treat that as a denial; it is never a permit.
func (p *PDP) Decide(ctx context.Context, ac actioncontract.ActionContract) (Outcome, error) {
	start := time.Now()
	now := p.now()

	// The operation is unknown until the registry resolves it, so early
	// failures are classified conservatively as consequential and fail closed.
	deny := func(code decision.ReasonCode, detail string, op tool.Operation, reasons ...decision.Reason) (Outcome, error) {
		rs := append([]decision.Reason{{Code: code, Detail: detail}}, reasons...)
		return p.finish(ac, op, decision.VerdictDeny, rs, nil, decision.NewRisk(0), start)
	}

	if err := ac.Validate(); err != nil {
		return deny(decision.ReasonParamsHashMismatch, err.Error(), unknownOperation())
	}
	if err := ac.CheckFresh(now); err != nil {
		return deny(decision.ReasonContractExpired, err.Error(), unknownOperation())
	}
	if p.replay.Seen(ac.Tenant, ac.Nonce, ac.ExpiresAt) {
		return deny(decision.ReasonNonceReplayed,
			"this contract nonce has already been used", unknownOperation())
	}

	_, op, err := p.registry.Resolve(ac.Principal, ac.ToolName, ac.Operation)
	if err != nil {
		var re *tools.ResolutionError
		if errors.As(err, &re) {
			return deny(re.Code, re.Detail, unknownOperation())
		}
		return deny(decision.ReasonToolUnknown, err.Error(), unknownOperation())
	}

	// Classify parameters before scoring or evaluating. The result is derived
	// here from the actual payload, never taken from the caller, so a
	// compromised agent cannot hide a secret by omitting a classification or
	// forge one to trigger a different rule.
	if p.inspector != nil {
		ac.DataClassification = p.inspector.Classifications(ac.Parameters)
	}

	// Session taint: if content this session (or subject) read earlier was
	// flagged, the action is treated as triggered by untrusted content. That
	// arms the untrusted-content rules and the risk signal; it can make a
	// decision stricter, never looser.
	var taintReasons []decision.Reason
	if p.taint != nil {
		subject := ""
		if ac.Principal.Subject != nil {
			subject = string(ac.Principal.Subject.ID)
		}
		if classes, ok := p.taint.Tainted(ac.Tenant, string(ac.Principal.Session), subject); ok {
			ac.Context.Provenance = append(ac.Context.Provenance, actioncontract.Source{
				URI: "runtimex:session-taint", Kind: taintSourceKind, Untrusted: true,
			})
			ac.DataClassification = mergeClasses(ac.DataClassification, classes)
			taintReasons = append(taintReasons, decision.Reason{
				Code:   decision.ReasonSessionTainted,
				Detail: "content read earlier in this session was flagged: " + strings.Join(classes, ","),
			})
		}
	}

	riskScore, riskReasons := risk.Score(risk.Input{
		Contract:  ac,
		Operation: op,
		// Destination allowlisting is not implemented; treating an unchecked
		// destination as allowed would invent a control, so RuntimeX only
		// scores this signal when a destination is actually named and the
		// egress layer has evaluated it. Until then no destination is named.
		DestinationAllowed: ac.Destination == "",
	})
	riskReasons = append(riskReasons, taintReasons...)

	approved := p.approvals.Granted(ac.Tenant, ac.ParametersHash)

	res, err := p.engine.Evaluate(policy.NewInput(ac, op, riskScore.Score, approved))
	if err != nil {
		// A policy that could not be evaluated did not decide. Failing open
		// here would silently drop a control.
		var ee *policy.EvaluationError
		detail := err.Error()
		if errors.As(err, &ee) {
			detail = ee.Error()
		}
		if op.Consequential() {
			return p.finish(ac, op, decision.VerdictDeny, append([]decision.Reason{
				{Code: decision.ReasonDegradedFailClosed, Detail: detail},
			}, riskReasons...), nil, riskScore, start)
		}
		return p.finish(ac, op, decision.VerdictAllow, append([]decision.Reason{
			{Code: decision.ReasonDegradedFailOpen, Detail: detail},
		}, riskReasons...), nil, riskScore, start)
	}

	reasons := append([]decision.Reason{}, res.Reasons...)
	reasons = append(reasons, riskReasons...)
	if res.WinningRule == "" {
		reasons = append(reasons, decision.Reason{
			Code:   decision.ReasonPolicyNoMatch,
			Detail: "no rule matched; the capability grant permits this action",
		})
	}
	if approved {
		reasons = append(reasons, decision.Reason{
			Code:   decision.ReasonApprovalGranted,
			Detail: "a recorded approval covers these exact parameters",
		})
	}

	return p.finish(ac, op, res.Verdict, reasons, res.Obligations, riskScore, start)
}

// finish assembles, validates, and records a decision.
//
// Evidence is written before the outcome is returned. If recording fails, the
// caller receives an error and no permitting verdict, because a permit RuntimeX
// cannot prove it issued is worse than a refusal.
func (p *PDP) finish(
	ac actioncontract.ActionContract,
	op tool.Operation,
	verdict decision.Verdict,
	reasons []decision.Reason,
	obligations []decision.Obligation,
	r decision.Risk,
	start time.Time,
) (Outcome, error) {
	d := decision.Decision{
		ID:                p.newID(),
		Tenant:            ac.Tenant,
		Principal:         ac.Principal,
		Tool:              ac.Tool,
		ToolName:          ac.ToolName,
		Operation:         ac.Operation,
		Resource:          ac.Resource,
		ParametersHash:    ac.ParametersHash,
		Verdict:           verdict,
		Reasons:           reasons,
		Risk:              r,
		Obligations:       obligations,
		DecidedAt:         p.now().UTC(),
		ContractExpiresAt: ac.ExpiresAt,
		Nonce:             ac.Nonce,
		Environment:       ac.Context.Environment,
		Destination:       ac.Destination,
		ContractID:        ac.ID,
		CorrelationID:     ac.CorrelationID,
		Proof: decision.Proof{
			PolicyBundleDigest: p.engine.Bundle().Digest(),
			EngineVersion:      EngineVersion,
		},
		EvaluatedIn: time.Since(start),
	}

	if err := d.Validate(); err != nil {
		return Outcome{}, fmt.Errorf("pdp: assembled an invalid decision: %w", err)
	}

	rec, err := p.evidence.Append(d)
	if err != nil {
		return Outcome{}, fmt.Errorf("pdp: cannot record decision: %w", err)
	}
	d.Proof.Sequence = rec.Sequence
	d.Proof.PrevHash = rec.PrevHash
	d.Proof.Hash = rec.Hash

	return Outcome{Decision: d, Record: rec}, nil
}

// unknownOperation is used before the registry has resolved the real operation.
//
// It is deliberately critical and irreversible so that Consequential() is true
// and any degraded path fails closed.
func unknownOperation() tool.Operation {
	return tool.Operation{
		Name:          "unknown",
		Sensitivity:   tool.SensitivityCritical,
		Reversibility: tool.ReversibilityIrreversible,
	}
}

type noApprovals struct{}

func (noApprovals) Granted(principal.TenantID, string) bool { return false }

// MemoryReplayCache enforces nonce single use within one process.
//
// A single-node data plane holds its own replay window; a multi-instance
// deployment needs a shared cache, which is why this is an interface.
type MemoryReplayCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func NewMemoryReplayCache() *MemoryReplayCache {
	return &MemoryReplayCache{seen: make(map[string]time.Time)}
}

// Seen records a nonce and reports whether it was already used.
func (c *MemoryReplayCache) Seen(tenant principal.TenantID, nonce string, expiry time.Time) bool {
	key := string(tenant) + "\x00" + nonce
	c.mu.Lock()
	defer c.mu.Unlock()

	// Entries are only useful until the contract they belong to expires, so
	// expired ones are dropped opportunistically rather than accumulating.
	now := time.Now()
	if len(c.seen) > 0 {
		for k, exp := range c.seen {
			if now.After(exp) {
				delete(c.seen, k)
			}
		}
	}

	if _, dup := c.seen[key]; dup {
		return true
	}
	c.seen[key] = expiry
	return false
}

// MemoryApprovals records approvals in process.
type MemoryApprovals struct {
	mu       sync.RWMutex
	approved map[string]struct{}
}

func NewMemoryApprovals() *MemoryApprovals {
	return &MemoryApprovals{approved: make(map[string]struct{})}
}

// Approve records an approval against a tenant and a parameter hash.
//
// Keying on the parameter hash is what stops an approval being reused for
// different parameters: approve a 240,000 transfer and only that payload is
// covered. It returns an error to match the durable store and the approvals
// Recorder interface; the in-memory implementation never fails.
func (a *MemoryApprovals) Approve(tenant principal.TenantID, parametersHash string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.approved[string(tenant)+"\x00"+parametersHash] = struct{}{}
	return nil
}

// Granted implements ApprovalStore.
func (a *MemoryApprovals) Granted(tenant principal.TenantID, parametersHash string) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	_, ok := a.approved[string(tenant)+"\x00"+parametersHash]
	return ok
}

// mergeClasses adds classes to a classification list without duplicates, in a
// stable order.
func mergeClasses(have, add []string) []string {
	set := map[string]struct{}{}
	for _, c := range have {
		set[c] = struct{}{}
	}
	for _, c := range add {
		set[c] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for c := range set {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}
