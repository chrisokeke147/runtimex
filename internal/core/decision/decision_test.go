package decision

import (
	"testing"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/actioncontract"
	"github.com/chrisokeke147/runtimex/internal/core/principal"
)

func testPrincipal() principal.Principal {
	return principal.Principal{
		Tenant:          "ten_try",
		Agent:           principal.Agent{ID: "agt_1", Name: "try-wallet-agent", Version: "1.4.2"},
		Subject:         &principal.Subject{ID: "usr_083", Type: "user", Role: "driver"},
		AssertionSource: principal.AssertionSourceRuntimeXVerified,
	}
}

func approvalObligation() Obligation {
	return Obligation{
		Kind: ObligationRequireApproval,
		Approval: &ApprovalRequirement{
			Approvers:     []string{"subject:self"},
			Channel:       "whatsapp",
			Timeout:       180 * time.Second,
			OnTimeout:     OnTimeoutDeny,
			RequireReauth: true,
		},
		Reason: "Driver withdrawal requires out-of-band confirmation",
	}
}

func baseDecision(v Verdict) Decision {
	d := Decision{
		ID:             "dec_1",
		Tenant:         "ten_try",
		Principal:      testPrincipal(),
		Tool:           "tl_wallet",
		ToolName:       "wallet",
		Operation:      "withdraw",
		Resource:       actioncontract.Resource{Type: "wallet", ID: "wallet-083"},
		ParametersHash: "sha256-placeholder",
		Verdict:        v,
		Risk:           NewRisk(72),
		DecidedAt:      time.Date(2026, 8, 18, 12, 0, 0, 0, time.UTC),
		Environment:    "production",
		Proof: Proof{
			PolicyBundleDigest: "abc123",
			EngineVersion:      "0.1.0",
			Sequence:           1,
		},
	}
	if v != VerdictAllow {
		d.Reasons = []Reason{{Code: ReasonPolicyMatch, Policy: "driver-withdrawal-otp@1"}}
	}
	switch v {
	case VerdictRequireApproval:
		d.Obligations = []Obligation{approvalObligation()}
	case VerdictAllowWithObligations:
		d.Obligations = []Obligation{{
			Kind:   ObligationConstrainParameter,
			Path:   "params.amount_minor",
			Max:    50000000,
			Reason: "capped at the per-transaction ceiling",
		}}
	}
	return d
}

// REQUIRE_APPROVAL must not permit execution. Any call site treating "not
// denied" as "may proceed" would turn an approval gate into a suggestion.
func TestPermitsExecution(t *testing.T) {
	cases := map[Verdict]bool{
		VerdictAllow:                true,
		VerdictAllowWithObligations: true,
		VerdictRequireApproval:      false,
		VerdictDeny:                 false,
	}
	for v, want := range cases {
		if got := v.PermitsExecution(); got != want {
			t.Errorf("%s.PermitsExecution() = %v, want %v", v, got, want)
		}
		if got := baseDecision(v).PermitsExecution(); got != want {
			t.Errorf("Decision{%s}.PermitsExecution() = %v, want %v", v, got, want)
		}
	}
}

func TestVerdictPredicates(t *testing.T) {
	if !VerdictRequireApproval.Pending() {
		t.Error("REQUIRE_APPROVAL must be pending")
	}
	if VerdictDeny.Pending() {
		t.Error("DENY must not be pending")
	}
	if !VerdictAllowWithObligations.RequiresObligations() {
		t.Error("ALLOW_WITH_OBLIGATIONS must require obligations")
	}
	for _, v := range []Verdict{"", "MAYBE", "allow"} {
		if v.Valid() {
			t.Errorf("%q should not be a valid verdict", v)
		}
		if _, err := ParseVerdict(string(v)); err == nil {
			t.Errorf("ParseVerdict(%q) should fail", v)
		}
	}
	for _, v := range []Verdict{VerdictAllow, VerdictDeny, VerdictRequireApproval, VerdictAllowWithObligations} {
		got, err := ParseVerdict(string(v))
		if err != nil || got != v {
			t.Errorf("ParseVerdict(%q) = (%v, %v)", v, got, err)
		}
	}
}

// A refusal that also carries instructions invites a caller to apply them and
// proceed anyway.
func TestDenyMustCarryNoObligations(t *testing.T) {
	d := baseDecision(VerdictDeny)
	d.Obligations = []Obligation{{
		Kind:  ObligationRedact,
		Paths: []string{"params.account_number"},
	}}
	if err := d.Validate(); err == nil {
		t.Fatal("Validate accepted a DENY carrying obligations")
	}
}

func TestAllowWithObligationsRequiresObligations(t *testing.T) {
	d := baseDecision(VerdictAllowWithObligations)
	d.Obligations = nil
	if err := d.Validate(); err == nil {
		t.Error("ALLOW_WITH_OBLIGATIONS with no obligations was accepted")
	}
}

// An approval obligation on ALLOW_WITH_OBLIGATIONS would let an action execute
// while claiming approval was required.
func TestAllowWithObligationsRejectsApprovalObligation(t *testing.T) {
	d := baseDecision(VerdictAllowWithObligations)
	d.Obligations = []Obligation{approvalObligation()}
	if err := d.Validate(); err == nil {
		t.Error("ALLOW_WITH_OBLIGATIONS carrying an approval obligation was accepted")
	}
}

func TestRequireApprovalNeedsApprovalObligation(t *testing.T) {
	d := baseDecision(VerdictRequireApproval)
	d.Obligations = nil
	if err := d.Validate(); err == nil {
		t.Error("REQUIRE_APPROVAL with no approval obligation was accepted")
	}

	d = baseDecision(VerdictRequireApproval)
	req, ok := d.ApprovalRequirement()
	if !ok {
		t.Fatal("ApprovalRequirement not found on a REQUIRE_APPROVAL decision")
	}
	if req.OnTimeout != OnTimeoutDeny {
		t.Errorf("OnTimeout = %q, want deny", req.OnTimeout)
	}
}

// An unanswered approval must be a refusal. A timeout that grants permission
// converts the gate into a delay, and an attacker only has to wait.
func TestApprovalTimeoutMustDeny(t *testing.T) {
	a := ApprovalRequirement{
		Approvers: []string{"role:finance-manager"},
		Channel:   "slack",
		Timeout:   time.Minute,
		OnTimeout: OnTimeout("allow"),
	}
	if err := a.Validate(); err == nil {
		t.Error("an approval requirement with on_timeout=allow was accepted")
	}
}

func TestApprovalRequirementValidation(t *testing.T) {
	cases := map[string]func(*ApprovalRequirement){
		"no approvers":     func(a *ApprovalRequirement) { a.Approvers = nil },
		"empty approver":   func(a *ApprovalRequirement) { a.Approvers = []string{"  "} },
		"no channel":       func(a *ApprovalRequirement) { a.Channel = "" },
		"zero timeout":     func(a *ApprovalRequirement) { a.Timeout = 0 },
		"negative timeout": func(a *ApprovalRequirement) { a.Timeout = -time.Second },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			a := *approvalObligation().Approval
			a.Approvers = append([]string(nil), a.Approvers...)
			mutate(&a)
			if err := a.Validate(); err == nil {
				t.Errorf("Validate accepted an approval requirement with %s", name)
			}
		})
	}
}

// A policy referencing an obligation RuntimeX does not implement must fail
// loudly. A silently dropped obligation is a control that appears to exist.
func TestUnknownObligationKindIsRejected(t *testing.T) {
	o := Obligation{Kind: ObligationKind("rate_limit"), Paths: []string{"x"}}
	if o.Kind.Valid() {
		t.Error("an unimplemented obligation kind reported itself valid")
	}
	if err := o.Validate(); err == nil {
		t.Error("Validate accepted an unimplemented obligation kind")
	}
}

func TestObligationValidation(t *testing.T) {
	cases := map[string]Obligation{
		"redact without paths":   {Kind: ObligationRedact},
		"redact with empty path": {Kind: ObligationRedact, Paths: []string{" "}},
		"constrain without path": {Kind: ObligationConstrainParameter, Max: 10},
		"constrain negative max": {Kind: ObligationConstrainParameter, Path: "params.x", Max: -1},
		"approval without terms": {Kind: ObligationRequireApproval},
	}
	for name, o := range cases {
		t.Run(name, func(t *testing.T) {
			if err := o.Validate(); err == nil {
				t.Errorf("Validate accepted %s", name)
			}
		})
	}

	ok := []Obligation{
		{Kind: ObligationRedact, Paths: []string{"params.account_number"}},
		{Kind: ObligationConstrainParameter, Path: "params.amount_minor", Max: 50000000},
		{Kind: ObligationConstrainParameter, Path: "params.amount_minor", Max: 0},
		approvalObligation(),
	}
	for _, o := range ok {
		if err := o.Validate(); err != nil {
			t.Errorf("Validate rejected a well-formed %s obligation: %v", o.Kind, err)
		}
	}
}

// Any outcome other than a clean allow must be explainable, because a denial an
// operator cannot explain is a denial they will eventually disable.
func TestNonAllowVerdictsRequireReasons(t *testing.T) {
	for _, v := range []Verdict{VerdictDeny, VerdictRequireApproval, VerdictAllowWithObligations} {
		d := baseDecision(v)
		d.Reasons = nil
		if err := d.Validate(); err == nil {
			t.Errorf("%s with no reasons was accepted", v)
		}
	}
	d := baseDecision(VerdictAllow)
	d.Reasons = nil
	if err := d.Validate(); err != nil {
		t.Errorf("a clean ALLOW should not require reasons: %v", err)
	}
}

func TestRiskClampingAndBands(t *testing.T) {
	cases := []struct {
		raw   int
		score int
		band  Band
	}{
		{-50, 0, BandLow},
		{0, 0, BandLow},
		{29, 29, BandLow},
		{30, 30, BandMedium},
		{59, 59, BandMedium},
		{60, 60, BandHigh},
		{79, 79, BandHigh},
		{80, 80, BandCritical},
		{100, 100, BandCritical},
		{250, 100, BandCritical},
	}
	for _, c := range cases {
		r := NewRisk(c.raw)
		if r.Score != c.score || r.Band != c.band {
			t.Errorf("NewRisk(%d) = {%d, %s}, want {%d, %s}", c.raw, r.Score, r.Band, c.score, c.band)
		}
	}
}

// The band must always agree with the score, so a hand-built decision cannot
// display "low" while scoring 91.
func TestValidateRejectsInconsistentRiskBand(t *testing.T) {
	d := baseDecision(VerdictDeny)
	d.Risk = Risk{Score: 91, Band: BandLow}
	if err := d.Validate(); err == nil {
		t.Error("Validate accepted a risk band inconsistent with its score")
	}

	d.Risk = Risk{Score: 200, Band: BandCritical}
	if err := d.Validate(); err == nil {
		t.Error("Validate accepted an out-of-range risk score")
	}
}

func TestValidateRejectsTenantMismatch(t *testing.T) {
	d := baseDecision(VerdictAllow)
	d.Tenant = "ten_other"
	if err := d.Validate(); err == nil {
		t.Error("Validate accepted a decision whose tenant differs from its principal's")
	}
}

func TestValidateRequiresCoreFields(t *testing.T) {
	cases := map[string]func(*Decision){
		"no id":          func(d *Decision) { d.ID = "" },
		"bad verdict":    func(d *Decision) { d.Verdict = "MAYBE" },
		"no tool name":   func(d *Decision) { d.ToolName = "" },
		"no operation":   func(d *Decision) { d.Operation = "" },
		"no params hash": func(d *Decision) { d.ParametersHash = "" },
		"no decided_at":  func(d *Decision) { d.DecidedAt = time.Time{} },
		"bad principal":  func(d *Decision) { d.Principal.Agent.Version = "" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			d := baseDecision(VerdictAllow)
			mutate(&d)
			if err := d.Validate(); err == nil {
				t.Errorf("Validate accepted a decision with %s", name)
			}
		})
	}
}

func TestValidateAcceptsWellFormedDecisions(t *testing.T) {
	for _, v := range []Verdict{VerdictAllow, VerdictDeny, VerdictRequireApproval, VerdictAllowWithObligations} {
		if err := baseDecision(v).Validate(); err != nil {
			t.Errorf("Validate rejected a well-formed %s decision: %v", v, err)
		}
	}
}

func TestReasonCodesAndQualified(t *testing.T) {
	d := baseDecision(VerdictDeny)
	d.Reasons = []Reason{
		{Code: ReasonPolicyMatch, Policy: "rider-deposit-only@1"},
		{Code: ReasonToolSensitivity, RiskWeight: 25},
	}
	codes := d.ReasonCodes()
	if len(codes) != 2 || codes[0] != ReasonPolicyMatch || codes[1] != ReasonToolSensitivity {
		t.Errorf("ReasonCodes() = %v", codes)
	}
	if got := d.Qualified(); got != "wallet.withdraw" {
		t.Errorf("Qualified() = %q, want wallet.withdraw", got)
	}
}

func TestReasonValidation(t *testing.T) {
	if err := (Reason{}).Validate(); err == nil {
		t.Error("a reason with no code was accepted")
	}
	if err := (Reason{Code: ReasonPolicyMatch, RiskWeight: -1}).Validate(); err == nil {
		t.Error("a reason with a negative risk weight was accepted")
	}
	if err := (Reason{Code: ReasonPolicyMatch}).Validate(); err != nil {
		t.Errorf("a well-formed reason was rejected: %v", err)
	}
}

func TestReasonString(t *testing.T) {
	if got := (Reason{Code: ReasonToolQuarantined}).String(); got != "TOOL.QUARANTINED" {
		t.Errorf("String() = %q", got)
	}
	r := Reason{Code: ReasonPolicyMatch, Detail: "amount exceeds threshold"}
	if got, want := r.String(), "POLICY.MATCH: amount exceeds threshold"; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
}

func BenchmarkDecisionValidate(b *testing.B) {
	d := baseDecision(VerdictRequireApproval)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := d.Validate(); err != nil {
			b.Fatal(err)
		}
	}
}
