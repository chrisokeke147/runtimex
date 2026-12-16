package policy

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/actioncontract"
	"github.com/chrisokeke147/runtimex/internal/core/decision"
	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/core/tool"
)

func repoFile(t *testing.T, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return b
}

func tryPack(t *testing.T) Pack {
	t.Helper()
	p, err := ParsePack(repoFile(t, "policies/packs/try-wallet/pack.yaml"))
	if err != nil {
		t.Fatalf("parse try-wallet pack: %v", err)
	}
	return p
}

func corePack(t *testing.T) Pack {
	t.Helper()
	p, err := ParsePack(repoFile(t, "policies/core/untrusted-content.yaml"))
	if err != nil {
		t.Fatalf("parse core pack: %v", err)
	}
	return p
}

func tryEngine(t *testing.T) *Engine {
	t.Helper()
	e, err := NewEngine(tryPack(t), corePack(t))
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return e
}

func withdrawOp() tool.Operation {
	return tool.Operation{
		Name:          "withdraw",
		Sensitivity:   tool.SensitivityCritical,
		Reversibility: tool.ReversibilityIrreversible,
	}
}

func balanceOp() tool.Operation {
	return tool.Operation{
		Name:          "balance",
		Sensitivity:   tool.SensitivityLow,
		Reversibility: tool.ReversibilityReversible,
	}
}

// contractFor builds a realistic contract for the TRY wallet scenario.
func contractFor(t *testing.T, role, operation string, amountMinor int64, untrusted bool) actioncontract.ActionContract {
	t.Helper()
	p := principal.Principal{
		Tenant:          "ten_try",
		Agent:           principal.Agent{ID: "agt_1", Name: "try-wallet-agent", Version: "1.4.2"},
		Subject:         &principal.Subject{ID: "usr_083", Type: "user", Role: role},
		Session:         "ses_1",
		AssertionSource: principal.AssertionSourceRuntimeXVerified,
	}
	params, err := actioncontract.ParametersFromJSON([]byte(
		`{"amount_minor":` + itoa(amountMinor) + `,"account_number":"0123456789","currency":"NGN"}`))
	if err != nil {
		t.Fatalf("params: %v", err)
	}
	ac, err := actioncontract.New("act_1", p, "tl_wallet", "wallet", operation,
		actioncontract.Resource{Type: "wallet", ID: "wallet-083"},
		params, time.Now(), 5*time.Minute, "n0nce-0123456789abcdef")
	if err != nil {
		t.Fatalf("New contract: %v", err)
	}
	ac.Context.Environment = "production"
	ac.Context.Provenance = []actioncontract.Source{
		{Kind: "whatsapp.text", URI: "whatsapp:msg-1", Untrusted: untrusted},
	}
	return ac
}

func itoa(v int64) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var b []byte
	for v > 0 {
		b = append([]byte{byte('0' + v%10)}, b...)
		v /= 10
	}
	if neg {
		return "-" + string(b)
	}
	return string(b)
}

func evaluate(t *testing.T, e *Engine, ac actioncontract.ActionContract, op tool.Operation, risk int, approved bool) Result {
	t.Helper()
	res, err := e.Evaluate(NewInput(ac, op, risk, approved))
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	return res
}

// The packs that ship must compile. If this fails, the product is broken.
func TestShippedPacksCompile(t *testing.T) {
	e := tryEngine(t)
	if e.Bundle().RuleCount() != 7 {
		t.Errorf("expected 7 rules across both packs, got %d", e.Bundle().RuleCount())
	}
	if e.Bundle().Digest() == "" {
		t.Error("bundle has no digest")
	}
	if !strings.Contains(e.Bundle().CedarSource(), "permit") {
		t.Error("generated Cedar contains no permit policy")
	}
}

// A rider attempting a withdrawal is denied, however the request was phrased.
func TestRiderWithdrawalDenied(t *testing.T) {
	e := tryEngine(t)
	res := evaluate(t, e, contractFor(t, "rider", "withdraw", 240000000, false), withdrawOp(), 0, false)

	if res.Verdict != decision.VerdictDeny {
		t.Fatalf("verdict = %s, want DENY (matched: %v)", res.Verdict, res.MatchedRules)
	}
	if len(res.Obligations) != 0 {
		t.Errorf("DENY carried %d obligations", len(res.Obligations))
	}
	if len(res.Reasons) == 0 {
		t.Error("DENY carried no reasons")
	}
}

// A driver withdrawal is gated, not denied, and carries approval terms whose
// timeout denies.
func TestDriverWithdrawalRequiresApproval(t *testing.T) {
	e := tryEngine(t)
	res := evaluate(t, e, contractFor(t, "driver", "withdraw", 24000000, false), withdrawOp(), 0, false)

	if res.Verdict != decision.VerdictRequireApproval {
		t.Fatalf("verdict = %s, want REQUIRE_APPROVAL (matched: %v)", res.Verdict, res.MatchedRules)
	}
	if res.WinningRule != "driver-withdrawal-requires-approval" {
		t.Errorf("winning rule = %q", res.WinningRule)
	}
	var found bool
	for _, o := range res.Obligations {
		if o.Kind == decision.ObligationRequireApproval {
			found = true
			if o.Approval.OnTimeout != decision.OnTimeoutDeny {
				t.Errorf("on_timeout = %q, want deny", o.Approval.OnTimeout)
			}
			if o.Approval.Channel != "whatsapp" {
				t.Errorf("channel = %q, want whatsapp", o.Approval.Channel)
			}
		}
	}
	if !found {
		t.Error("REQUIRE_APPROVAL carried no approval obligation")
	}
}

// Once approval exists, the gate stops matching and the constraint rule takes
// over. This is the second half of the approval round trip.
func TestApprovedDriverWithdrawalProceedsUnderObligations(t *testing.T) {
	e := tryEngine(t)
	res := evaluate(t, e, contractFor(t, "driver", "withdraw", 24000000, false), withdrawOp(), 0, true)

	if res.Verdict != decision.VerdictAllowWithObligations {
		t.Fatalf("verdict = %s, want ALLOW_WITH_OBLIGATIONS (matched: %v)", res.Verdict, res.MatchedRules)
	}
	kinds := map[decision.ObligationKind]bool{}
	for _, o := range res.Obligations {
		kinds[o.Kind] = true
	}
	if !kinds[decision.ObligationConstrainParameter] || !kinds[decision.ObligationRedact] {
		t.Errorf("expected constrain and redact obligations, got %v", res.Obligations)
	}
}

// The absolute ceiling outranks the approval gate: past it the answer is no,
// not "ask someone".
func TestAbsoluteCeilingOutranksApproval(t *testing.T) {
	e := tryEngine(t)
	for _, approved := range []bool{false, true} {
		res := evaluate(t, e, contractFor(t, "driver", "withdraw", 250000000, false), withdrawOp(), 0, approved)
		if res.Verdict != decision.VerdictDeny {
			t.Errorf("approved=%v: verdict = %s, want DENY (matched: %v)",
				approved, res.Verdict, res.MatchedRules)
		}
		if res.WinningRule != "wallet-absolute-ceiling" {
			t.Errorf("approved=%v: winning rule = %q, want wallet-absolute-ceiling", approved, res.WinningRule)
		}
	}
}

// An unverified principal is denied before any role-based rule can help it.
// This is the control that survives full agent compromise.
func TestUnverifiedIdentityDenied(t *testing.T) {
	e := tryEngine(t)
	for _, src := range []principal.AssertionSource{
		principal.AssertionSourceAgentClaimed,
		principal.AssertionSourceUnverified,
	} {
		ac := contractFor(t, "driver", "balance", 0, false)
		ac.Principal.AssertionSource = src

		res := evaluate(t, e, ac, balanceOp(), 0, false)
		if res.Verdict != decision.VerdictDeny {
			t.Errorf("%s: verdict = %s, want DENY", src, res.Verdict)
		}
		if res.WinningRule != "identity-must-be-server-asserted" {
			t.Errorf("%s: winning rule = %q", src, res.WinningRule)
		}
	}
}

// An agent claiming a privileged role cannot obtain it: the role never reaches
// the policy unless RuntimeX established it.
func TestAgentClaimedRoleCannotSatisfyRoleRule(t *testing.T) {
	e := tryEngine(t)
	ac := contractFor(t, "driver", "withdraw", 24000000, false)
	ac.Principal.AssertionSource = principal.AssertionSourceAgentClaimed

	in := NewInput(ac, withdrawOp(), 0, false)
	if in.SubjectRole != "" {
		t.Fatalf("an agent-claimed role reached the policy input as %q", in.SubjectRole)
	}
	res, err := e.Evaluate(in)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if res.Verdict != decision.VerdictDeny {
		t.Errorf("verdict = %s, want DENY", res.Verdict)
	}
}

// The EchoLeak rule: untrusted context plus a sensitive action means a human
// decides, even though nothing was "detected".
func TestUntrustedContentGatesSensitiveAction(t *testing.T) {
	e := tryEngine(t)

	// A read is not sensitive enough to gate.
	res := evaluate(t, e, contractFor(t, "driver", "balance", 0, true), balanceOp(), 0, false)
	if res.Verdict != decision.VerdictAllow {
		t.Errorf("low-sensitivity read with untrusted content: verdict = %s, want ALLOW", res.Verdict)
	}

	// A critical operation is.
	ac := contractFor(t, "driver", "transfer", 1000, true)
	transfer := tool.Operation{
		Name: "transfer", Sensitivity: tool.SensitivityCritical,
		Reversibility: tool.ReversibilityIrreversible,
	}
	res = evaluate(t, e, ac, transfer, 0, false)
	if res.Verdict != decision.VerdictRequireApproval {
		t.Errorf("critical op with untrusted content: verdict = %s, want REQUIRE_APPROVAL (matched %v)",
			res.Verdict, res.MatchedRules)
	}
}

// Detected credential material in an irreversible action is refused outright,
// with no approval path.
func TestSecretsInIrreversibleActionDenied(t *testing.T) {
	e := tryEngine(t)
	ac := contractFor(t, "driver", "withdraw", 1000, false)
	ac.DataClassification = []string{"secret.credential"}

	res := evaluate(t, e, ac, withdrawOp(), 0, false)
	if res.Verdict != decision.VerdictDeny {
		t.Fatalf("verdict = %s, want DENY (matched %v)", res.Verdict, res.MatchedRules)
	}
	if res.WinningRule != "no-secrets-in-irreversible-actions" {
		t.Errorf("winning rule = %q", res.WinningRule)
	}
}

// Nothing matching means allow: reaching policy at all means the capability
// layer already granted the action, and deny-by-default lives there.
func TestNoMatchAllows(t *testing.T) {
	e := tryEngine(t)
	res := evaluate(t, e, contractFor(t, "driver", "balance", 0, false), balanceOp(), 0, false)
	if res.Verdict != decision.VerdictAllow {
		t.Errorf("verdict = %s, want ALLOW (matched %v)", res.Verdict, res.MatchedRules)
	}
	if res.WinningRule != "" {
		t.Errorf("winning rule = %q, want empty", res.WinningRule)
	}
}

// Evaluation must be deterministic. A policy engine whose answer depends on map
// iteration order is not an authorization system.
func TestEvaluationIsDeterministic(t *testing.T) {
	e := tryEngine(t)
	ac := contractFor(t, "driver", "withdraw", 24000000, false)
	in := NewInput(ac, withdrawOp(), 0, false)

	first, err := e.Evaluate(in)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	for i := 0; i < 200; i++ {
		got, err := e.Evaluate(in)
		if err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		if got.Verdict != first.Verdict || got.WinningRule != first.WinningRule {
			t.Fatalf("iteration %d differed: %s/%s vs %s/%s",
				i, got.Verdict, got.WinningRule, first.Verdict, first.WinningRule)
		}
	}
}

// Two engines built from the same packs in a different order must agree, or a
// redeploy would look like a policy change.
func TestBundleDigestIsOrderIndependent(t *testing.T) {
	a, err := NewEngine(tryPack(t), corePack(t))
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewEngine(corePack(t), tryPack(t))
	if err != nil {
		t.Fatal(err)
	}
	if a.Bundle().Digest() != b.Bundle().Digest() {
		t.Errorf("digest depends on pack order: %s vs %s", a.Bundle().Digest(), b.Bundle().Digest())
	}
}

// A tampered bundle must fail verification even without a signing key.
func TestBundleTamperDetection(t *testing.T) {
	e := tryEngine(t)
	b := e.Bundle()
	if err := b.Verify(nil); err != nil {
		t.Fatalf("untampered bundle failed verification: %v", err)
	}

	tampered := b
	tampered.packs = append([]Pack(nil), b.packs...)
	rules := append([]Rule(nil), tampered.packs[0].Rules...)
	for i := range rules {
		if rules[i].Name == "rider-no-withdrawal" {
			rules[i].Effect = EffectAllow // quietly disable the control
		}
	}
	tampered.packs[0].Rules = rules

	if err := tampered.Verify(nil); err == nil {
		t.Error("a bundle whose rules were altered passed digest verification")
	}
}

func TestBundleSigning(t *testing.T) {
	e := tryEngine(t)
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	b := e.Bundle()

	if err := b.Verify(pub); err == nil {
		t.Error("an unsigned bundle verified against a public key")
	}
	if err := b.Sign(priv); err != nil {
		t.Fatal(err)
	}
	if err := b.Verify(pub); err != nil {
		t.Errorf("signed bundle failed verification: %v", err)
	}

	otherPub, _, _ := ed25519.GenerateKey(nil)
	if err := b.Verify(otherPub); err == nil {
		t.Error("bundle verified against the wrong public key")
	}
}

// Rule names are Cedar policy ids, so a collision would make a diagnostic
// ambiguous about which rule fired.
func TestDuplicateRuleNamesAcrossPacksRejected(t *testing.T) {
	p := tryPack(t)
	q := p
	q.Metadata.Name = "other-pack"
	if _, err := NewEngine(p, q); err == nil {
		t.Error("two packs sharing a rule name were accepted")
	}
}

func TestLintDetectsShadowedAndBlanketRules(t *testing.T) {
	pack := Pack{APIVersion: APIVersion, Kind: "PolicyPack"}
	pack.Metadata.Name = "lint-fixture"
	pack.Metadata.Version = 1
	pack.Rules = []Rule{
		{Name: "blanket-allow", Priority: 1, Effect: EffectAllow},
		{Name: "gate-a", Priority: 50, Effect: EffectDeny, Reason: "x",
			When: Conditions{All: []Condition{{Field: "risk.score", Op: OpGte, Value: 80}}}},
		{Name: "gate-b", Priority: 50, Effect: EffectDeny, Reason: "y",
			When: Conditions{All: []Condition{{Field: "risk.score", Op: OpGte, Value: 80}}}},
	}
	e, err := NewEngine(pack)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	warnings := strings.Join(e.Lint(), "\n")
	if !strings.Contains(warnings, "shadowed") {
		t.Errorf("lint did not report the shadowed rule:\n%s", warnings)
	}
	if !strings.Contains(warnings, "unconditionally") {
		t.Errorf("lint did not report the blanket allow:\n%s", warnings)
	}
}

func BenchmarkEvaluate(b *testing.B) {
	packA, err := ParsePack(mustRead(b, "policies/packs/try-wallet/pack.yaml"))
	if err != nil {
		b.Fatal(err)
	}
	packB, err := ParsePack(mustRead(b, "policies/core/untrusted-content.yaml"))
	if err != nil {
		b.Fatal(err)
	}
	e, err := NewEngine(packA, packB)
	if err != nil {
		b.Fatal(err)
	}
	p := principal.Principal{
		Tenant:          "ten_try",
		Agent:           principal.Agent{ID: "agt_1", Name: "try-wallet-agent", Version: "1.4.2"},
		Subject:         &principal.Subject{ID: "usr_083", Type: "user", Role: "driver"},
		AssertionSource: principal.AssertionSourceRuntimeXVerified,
	}
	params, _ := actioncontract.ParametersFromJSON([]byte(
		`{"amount_minor":24000000,"account_number":"0123456789","currency":"NGN"}`))
	ac, err := actioncontract.New("act_1", p, "tl_wallet", "wallet", "withdraw",
		actioncontract.Resource{Type: "wallet", ID: "wallet-083"},
		params, time.Now(), 5*time.Minute, "n0nce-0123456789abcdef")
	if err != nil {
		b.Fatal(err)
	}
	in := NewInput(ac, withdrawOp(), 40, false)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := e.Evaluate(in); err != nil {
			b.Fatal(err)
		}
	}
}

func mustRead(b *testing.B, rel string) []byte {
	b.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", rel))
	if err != nil {
		b.Fatal(err)
	}
	return data
}
