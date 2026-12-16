package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/cedar-policy/cedar-go"
	"github.com/cedar-policy/cedar-go/types"
	"github.com/chrisokeke147/runtimex/internal/core/decision"
)

// Engine evaluates a compiled policy bundle.
//
// It is immutable once built and safe for concurrent use: evaluation reads the
// Cedar policy set and allocates only per-request state. Policy changes produce
// a new Engine rather than mutating this one, so a request is never evaluated
// against a half-swapped rule set.
type Engine struct {
	bundle    Bundle
	policySet *cedar.PolicySet
	rules     map[string]Rule // by rule name, which is also the Cedar policy id
	order     []Rule          // deterministic evaluation order
}

// Result is the outcome of evaluating a bundle against one request.
type Result struct {
	// Verdict is what the winning rule decided, or ALLOW when no rule matched.
	Verdict decision.Verdict

	// WinningRule is the rule that determined the verdict, empty when none
	// matched.
	WinningRule string

	// MatchedRules lists every rule that matched, in evaluation order. Recorded
	// even when it did not win, because "which other rules also applied" is the
	// question an operator asks when a decision surprises them.
	MatchedRules []string

	Reasons     []decision.Reason
	Obligations []decision.Obligation
}

// NewEngine compiles packs into an evaluable engine.
func NewEngine(packs ...Pack) (*Engine, error) {
	if len(packs) == 0 {
		return nil, fmt.Errorf("policy: at least one pack is required")
	}

	e := &Engine{
		policySet: cedar.NewPolicySet(),
		rules:     make(map[string]Rule),
	}

	// Rule names are the Cedar policy ids, so they must be unique across packs.
	// A collision would make a diagnostic ambiguous about which rule fired.
	owner := make(map[string]string)
	var srcParts []string

	for _, p := range packs {
		if err := p.Validate(); err != nil {
			return nil, err
		}
		for _, r := range sortedRules(p.Rules) {
			if prev, dup := owner[r.Name]; dup {
				return nil, fmt.Errorf("policy: rule name %q defined in both pack %q and pack %q",
					r.Name, prev, p.Metadata.Name)
			}
			owner[r.Name] = p.Metadata.Name

			src, err := CompileRule(r)
			if err != nil {
				return nil, err
			}
			list, err := cedar.NewPolicyListFromBytes(r.Name+".cedar", []byte(src))
			if err != nil {
				return nil, fmt.Errorf("policy: rule %q produced invalid Cedar: %w\n%s", r.Name, err, src)
			}
			if len(list) != 1 {
				return nil, fmt.Errorf("policy: rule %q produced %d Cedar policies, want 1", r.Name, len(list))
			}
			if !e.policySet.Add(cedar.PolicyID(r.Name), list[0]) {
				return nil, fmt.Errorf("policy: duplicate Cedar policy id %q", r.Name)
			}
			e.rules[r.Name] = r
			e.order = append(e.order, r)
			srcParts = append(srcParts, src)
		}
		e.bundle.packs = append(e.bundle.packs, p)
	}

	// Order the merged rule set once, so evaluation order does not depend on
	// the order packs were passed in.
	e.order = sortedRules(e.order)

	e.bundle.cedar = strings.Join(srcParts, "\n")
	sum := sha256.Sum256(e.bundle.CanonicalForm())
	e.bundle.digest = hex.EncodeToString(sum[:])
	return e, nil
}

// Bundle returns the compiled bundle.
func (e *Engine) Bundle() Bundle { return e.bundle }

// Rules returns the rules in evaluation order.
func (e *Engine) Rules() []Rule { return append([]Rule(nil), e.order...) }

// Evaluate runs the bundle against one request.
//
// Cedar decides which rules match. RuntimeX decides what a match means: rules
// are resolved by explicit priority, and the winner's effect becomes the
// verdict. When nothing matches, the result is ALLOW — reaching policy at all
// means the capability layer already granted the action, and deny-by-default
// lives there.
func (e *Engine) Evaluate(in Input) (Result, error) {
	req := cedar.Request{
		Principal: cedar.NewEntityUID("RuntimeX::Agent", types.String(in.AgentName)),
		Action:    cedar.NewEntityUID("RuntimeX::Action", types.String(in.ActionQualified())),
		Resource:  cedar.NewEntityUID("RuntimeX::Resource", types.String(in.ResourceKey())),
		Context:   in.cedarContext(),
	}

	_, diag := cedar.Authorize(e.policySet, types.EntityMap{}, req)

	// An evaluation error means the policy did not get to decide. Treating it
	// as a non-match would silently drop a control, so it is surfaced and the
	// caller fails closed for consequential actions.
	if len(diag.Errors) > 0 {
		msgs := make([]string, 0, len(diag.Errors))
		for _, er := range diag.Errors {
			msgs = append(msgs, fmt.Sprintf("%s: %v", er.PolicyID, er.Message))
		}
		return Result{}, &EvaluationError{Messages: msgs}
	}

	matched := make(map[string]struct{}, len(diag.Reasons))
	for _, r := range diag.Reasons {
		matched[string(r.PolicyID)] = struct{}{}
	}

	res := Result{Verdict: decision.VerdictAllow}
	var winner *Rule
	for i := range e.order {
		r := e.order[i]
		if _, ok := matched[r.Name]; !ok {
			continue
		}
		res.MatchedRules = append(res.MatchedRules, r.Name)
		if winner == nil {
			winner = &e.order[i]
		}
	}

	if winner == nil {
		return res, nil
	}

	res.Verdict = winner.Effect.Verdict()
	res.WinningRule = winner.Name
	res.Reasons = append(res.Reasons, decision.Reason{
		Code:   decision.ReasonPolicyMatch,
		Detail: winner.Reason,
		Policy: e.policyRef(winner.Name),
	})

	obs, err := winner.toObligations()
	if err != nil {
		return Result{}, fmt.Errorf("policy: rule %q: %w", winner.Name, err)
	}
	res.Obligations = obs
	return res, nil
}

// policyRef renders a rule as "pack/rule@packVersion" for the decision record.
func (e *Engine) policyRef(rule string) string {
	for _, p := range e.bundle.packs {
		for _, r := range p.Rules {
			if r.Name == rule {
				return fmt.Sprintf("%s/%s@%d", p.Metadata.Name, rule, p.Metadata.Version)
			}
		}
	}
	return rule
}

// EvaluationError reports that one or more policies could not be evaluated.
type EvaluationError struct{ Messages []string }

func (e *EvaluationError) Error() string {
	return "policy: evaluation error: " + strings.Join(e.Messages, "; ")
}

// Lint reports rules that are suspicious rather than invalid.
//
// These are the failure modes that pass validation and still leave a gap: a
// rule that can never fire, or a critical operation reachable with no gate. A
// policy that looks like coverage and is not is worse than an absent one.
func (e *Engine) Lint() []string {
	var out []string

	// Two rules with identical priority, effect, match and conditions: the
	// second can never be the winner.
	seen := map[string]string{}
	for _, r := range e.order {
		body, err := compileBody(r)
		if err != nil {
			continue
		}
		key := fmt.Sprintf("%d|%s|%s", r.Priority, r.Effect, body)
		if prev, dup := seen[key]; dup {
			out = append(out, fmt.Sprintf(
				"rule %q is shadowed by %q: identical priority, effect and conditions", r.Name, prev))
			continue
		}
		seen[key] = r.Name
	}

	// An unconditional allow at the highest priority masks everything below it.
	for _, r := range e.order {
		if r.Effect == EffectAllow && r.When.empty() && len(r.Match.Agents) == 0 &&
			len(r.Match.Tools) == 0 && len(r.Match.Operations) == 0 {
			out = append(out, fmt.Sprintf(
				"rule %q allows every action unconditionally at priority %d", r.Name, r.Priority))
		}
	}

	sort.Strings(out)
	return out
}
