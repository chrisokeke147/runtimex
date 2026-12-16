package decision

import (
	"fmt"
	"strings"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/actioncontract"
	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/core/tool"
)

// Band groups a risk score for display and coarse policy conditions.
type Band string

const (
	BandLow      Band = "low"      // 0-29
	BandMedium   Band = "medium"   // 30-59
	BandHigh     Band = "high"     // 60-79
	BandCritical Band = "critical" // 80-100
)

// MaxRiskScore is the ceiling for a risk score.
const MaxRiskScore = 100

// Risk is the explainable score attached to a decision.
//
// It is explanation and policy input, never authority. Nothing in this package
// converts a Risk into a Verdict, and that absence is deliberate: an opaque
// score that can independently block is unfalsifiable and un-auditable.
type Risk struct {
	Score int
	Band  Band
}

// NewRisk builds a Risk from a raw weight sum, clamping to the valid range.
//
// Clamping rather than erroring is correct here: signal weights are additive
// and a new signal must not be able to make scoring fail. Overflow past 100 is
// already "as bad as it gets".
func NewRisk(rawScore int) Risk {
	s := rawScore
	if s < 0 {
		s = 0
	}
	if s > MaxRiskScore {
		s = MaxRiskScore
	}
	return Risk{Score: s, Band: bandFor(s)}
}

func bandFor(score int) Band {
	switch {
	case score >= 80:
		return BandCritical
	case score >= 60:
		return BandHigh
	case score >= 30:
		return BandMedium
	default:
		return BandLow
	}
}

// Proof carries the fields that make a decision independently verifiable.
type Proof struct {
	// PolicyBundleDigest is the hex SHA-256 of the signed bundle that was
	// evaluated. It answers "which rules were actually in force".
	PolicyBundleDigest string

	// EngineVersion identifies the evaluator, so a decision can be reproduced
	// against the code that made it.
	EngineVersion string

	// Sequence is this record's position in its tenant's hash chain,
	// monotonically increasing from 1.
	Sequence uint64

	// PrevHash is the hash of the preceding record in the tenant's chain. Empty
	// only for the genesis record.
	PrevHash string

	// Hash is this record's own hash. Computed by the evidence layer, which
	// owns the chain construction; core only carries it.
	Hash string
}

// Decision is what RuntimeX concluded about one attempted action.
//
// It records parameters by hash only. Raw parameter values are never part of
// this type, so shipping a Decision to the control plane cannot leak content.
type Decision struct {
	ID string

	// WHO
	Tenant    principal.TenantID
	Principal principal.Principal

	// WHAT
	Tool           tool.ID
	ToolName       string
	Operation      string
	Resource       actioncontract.Resource
	ParametersHash string

	// WHY
	Verdict     Verdict
	Reasons     []Reason
	Risk        Risk
	Obligations []Obligation

	// WHEN
	DecidedAt         time.Time
	ContractExpiresAt time.Time
	Nonce             string

	// WHERE
	Environment string
	Destination string

	// Correlation
	ContractID    actioncontract.ID
	CorrelationID string

	// PROOF
	Proof Proof

	// EvaluatedIn is how long the decision took. Measured, not estimated; it is
	// the number benchmarks report against.
	EvaluatedIn time.Duration
}

// Qualified returns the "tool.operation" name this decision concerns.
func (d Decision) Qualified() string { return d.ToolName + "." + d.Operation }

// PermitsExecution reports whether the action may execute now.
func (d Decision) PermitsExecution() bool { return d.Verdict.PermitsExecution() }

// ReasonCodes returns just the codes, for metrics and alert routing.
func (d Decision) ReasonCodes() []ReasonCode {
	out := make([]ReasonCode, 0, len(d.Reasons))
	for _, r := range d.Reasons {
		out = append(out, r.Code)
	}
	return out
}

// ApprovalRequirement returns the approval terms when one is attached.
func (d Decision) ApprovalRequirement() (ApprovalRequirement, bool) {
	for _, o := range d.Obligations {
		if o.Kind == ObligationRequireApproval && o.Approval != nil {
			return *o.Approval, true
		}
	}
	return ApprovalRequirement{}, false
}

// Validate enforces the invariants that keep a decision coherent.
//
// These are checked at construction rather than trusted, because every one of
// them describes a way a decision could be misread by a caller into executing
// something it should not have.
func (d Decision) Validate() error {
	if strings.TrimSpace(d.ID) == "" {
		return fmt.Errorf("decision: id is required")
	}
	if !d.Verdict.Valid() {
		return fmt.Errorf("decision: unknown verdict %q", d.Verdict)
	}
	if err := d.Principal.Validate(); err != nil {
		return fmt.Errorf("decision: %w", err)
	}
	if d.Tenant != d.Principal.Tenant {
		return fmt.Errorf("decision: tenant %q does not match principal tenant %q",
			d.Tenant, d.Principal.Tenant)
	}
	if strings.TrimSpace(d.ToolName) == "" {
		return fmt.Errorf("decision: tool name is required")
	}
	if strings.TrimSpace(d.Operation) == "" {
		return fmt.Errorf("decision: operation is required")
	}
	if strings.TrimSpace(d.ParametersHash) == "" {
		return fmt.Errorf("decision: parameters hash is required")
	}
	if d.DecidedAt.IsZero() {
		return fmt.Errorf("decision: decided_at is required")
	}
	if d.Risk.Score < 0 || d.Risk.Score > MaxRiskScore {
		return fmt.Errorf("decision: risk score %d out of range 0..%d", d.Risk.Score, MaxRiskScore)
	}
	if d.Risk.Band != bandFor(d.Risk.Score) {
		return fmt.Errorf("decision: risk band %q does not match score %d", d.Risk.Band, d.Risk.Score)
	}

	// Every outcome other than a clean allow must be explainable.
	if d.Verdict != VerdictAllow && len(d.Reasons) == 0 {
		return fmt.Errorf("decision: verdict %s requires at least one reason", d.Verdict)
	}
	for i, r := range d.Reasons {
		if err := r.Validate(); err != nil {
			return fmt.Errorf("decision: reason[%d]: %w", i, err)
		}
	}
	for i, o := range d.Obligations {
		if err := o.Validate(); err != nil {
			return fmt.Errorf("decision: obligation[%d]: %w", i, err)
		}
	}

	switch d.Verdict {
	case VerdictDeny:
		// A refusal that also carries instructions invites a caller to apply
		// them and proceed.
		if len(d.Obligations) > 0 {
			return fmt.Errorf("decision: DENY must carry no obligations, got %d", len(d.Obligations))
		}
	case VerdictAllowWithObligations:
		if len(d.Obligations) == 0 {
			return fmt.Errorf("decision: ALLOW_WITH_OBLIGATIONS requires at least one obligation")
		}
		for _, o := range d.Obligations {
			if o.Kind == ObligationRequireApproval {
				return fmt.Errorf("decision: ALLOW_WITH_OBLIGATIONS must not carry an approval obligation; use REQUIRE_APPROVAL")
			}
		}
	case VerdictRequireApproval:
		if _, ok := d.ApprovalRequirement(); !ok {
			return fmt.Errorf("decision: REQUIRE_APPROVAL requires an approval obligation")
		}
	}
	return nil
}
