// Package risk scores an action from deterministic signals.
//
// # Policy is the authority; risk is a signal
//
// Nothing in this package produces a verdict. Score returns a number and the
// reasons that produced it; policies may test risk.score, and an operator may
// triage by it, but a score never blocks on its own. An opaque number that can
// independently deny is unfalsifiable and un-auditable, and it is how security
// products lose the trust of the teams running them.
//
// # Every signal is deterministic in V1
//
// No model, no inference, no network call. Each signal is a bounded, named
// contribution derived from data RuntimeX already holds, and each one emits a
// reason code carrying its weight. Two identical requests always score
// identically, which is what makes the score testable and a decision
// reproducible.
//
// ML-derived signals (behavioural baselining, semantic injection scoring) are
// deliberately absent. They belong here later as additional inputs, computed
// out of band, never as the authority.
package risk

import (
	"github.com/chrisokeke147/runtimex/internal/core/actioncontract"
	"github.com/chrisokeke147/runtimex/internal/core/decision"
	"github.com/chrisokeke147/runtimex/internal/core/tool"
)

// Signal weights. Each is capped by construction, so no single signal can
// saturate the score on its own and adding a signal cannot break scoring.
const (
	WeightSensitivityCritical = 25
	WeightSensitivityHigh     = 15
	WeightSensitivityMedium   = 5

	WeightIrreversible = 20
	WeightCompensable  = 8

	WeightUntrustedContent = 15
	// Deliberately modest: injection detection misses real attacks and flags
	// some benign text, so it nudges the score rather than dominating it.
	WeightInjectionSignal = 10
	WeightSecretDetected  = 15
	WeightPIIDetected     = 10

	WeightUnverifiedIdentity = 20
	WeightNoDestinationAllow = 15
)

// Input is what the scorer reads. It is assembled by the PDP from
// RuntimeX-derived facts only; nothing here is caller-asserted.
type Input struct {
	Contract  actioncontract.ActionContract
	Operation tool.Operation

	// DestinationAllowed reports whether the egress target is on the allowlist.
	// Only meaningful when the contract names a destination.
	DestinationAllowed bool
}

// Score computes the risk score and the reasons behind it.
//
// The reasons are the product, not the number: a score of 72 tells an operator
// nothing, while "critical operation, irreversible, triggered by untrusted
// content" tells them what to do.
func Score(in Input) (decision.Risk, []decision.Reason) {
	var total int
	var reasons []decision.Reason

	add := func(code decision.ReasonCode, weight int, detail string) {
		total += weight
		reasons = append(reasons, decision.Reason{
			Code:       code,
			Detail:     detail,
			RiskWeight: weight,
		})
	}

	switch in.Operation.Sensitivity {
	case tool.SensitivityCritical:
		add(decision.ReasonToolSensitivity, WeightSensitivityCritical, "operation is classified critical")
	case tool.SensitivityHigh:
		add(decision.ReasonToolSensitivity, WeightSensitivityHigh, "operation is classified high")
	case tool.SensitivityMedium:
		add(decision.ReasonToolSensitivity, WeightSensitivityMedium, "operation is classified medium")
	}

	switch in.Operation.Reversibility {
	case tool.ReversibilityIrreversible:
		add(decision.ReasonActionIrreversible, WeightIrreversible, "operation cannot be undone")
	case tool.ReversibilityCompensable:
		add(decision.ReasonActionIrreversible, WeightCompensable,
			"operation is compensable by "+in.Operation.CompensatingOperation)
	}

	if in.Contract.Context.HasUntrustedContent() {
		add(decision.ReasonUntrustedContent, WeightUntrustedContent,
			"action was triggered by attacker-reachable content")
	}

	// An unverified principal is a large signal in its own right. Policy
	// normally denies it outright, but when a deployment chooses to permit
	// unverified reads, the score should still reflect what is happening.
	if !in.Contract.Principal.AssertionSource.Trusted() {
		add(decision.ReasonIdentityUnverified, WeightUnverifiedIdentity,
			"principal attributes were not verified by RuntimeX")
	}

	var secrets, pii, injection int
	for _, c := range in.Contract.DataClassification {
		switch {
		case len(c) >= 7 && c[:7] == "secret.":
			secrets++
		case len(c) >= 4 && c[:4] == "pii.":
			pii++
		case len(c) >= 10 && c[:10] == "injection.":
			injection++
		}
	}
	if injection > 0 {
		add(decision.ReasonInjectionSuspected, WeightInjectionSignal,
			"prompt-injection indicators detected (a signal, not a verdict)")
	}
	if secrets > 0 {
		add(decision.ReasonSecretDetected, WeightSecretDetected,
			"credential material detected in parameters")
	}
	if pii > 0 {
		add(decision.ReasonPIIDetected, WeightPIIDetected,
			"personal data detected in parameters")
	}

	if in.Contract.Destination != "" && !in.DestinationAllowed {
		add(decision.ReasonNovelDestination, WeightNoDestinationAllow,
			"destination is not on the allowlist")
	}

	return decision.NewRisk(total), reasons
}
