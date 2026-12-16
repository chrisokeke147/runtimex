package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/actioncontract"
	"github.com/chrisokeke147/runtimex/internal/core/decision"
	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/enforcement/evidence"
)

func sampleDecision(seq int, verdict decision.Verdict) decision.Decision {
	p := principal.Principal{
		Tenant:          "ten_try",
		Agent:           principal.Agent{ID: "agt_1", Name: "try-wallet-agent", Version: "1.4.2"},
		Subject:         &principal.Subject{ID: "usr_083", Type: "user", Role: "driver"},
		AssertionSource: principal.AssertionSourceRuntimeXVerified,
	}
	d := decision.Decision{
		ID:                "dec_" + strings.Repeat("a", seq),
		Tenant:            p.Tenant,
		Principal:         p,
		Tool:              "tl_wallet",
		ToolName:          "wallet",
		Operation:         "withdraw",
		Resource:          actioncontract.Resource{Type: "wallet", ID: "wallet-083"},
		ParametersHash:    "abc123",
		Verdict:           verdict,
		Risk:              decision.NewRisk(72),
		DecidedAt:         time.Date(2026, 8, 18, 12, 0, seq, 0, time.UTC),
		ContractExpiresAt: time.Date(2026, 8, 18, 12, 5, seq, 0, time.UTC),
		Nonce:             "n0nce-0123456789abcdef",
		Environment:       "production",
		ContractID:        "act_1",
		Proof: decision.Proof{
			PolicyBundleDigest: "bundle-digest",
			EngineVersion:      "0.1.0",
		},
		EvaluatedIn: 2400 * time.Microsecond,
	}
	if verdict != decision.VerdictAllow {
		d.Reasons = []decision.Reason{
			{Code: decision.ReasonPolicyMatch, Policy: "try-wallet/driver-withdrawal-requires-approval@1"},
			{Code: decision.ReasonToolSensitivity, RiskWeight: 25},
		}
	}
	if verdict == decision.VerdictRequireApproval {
		d.Obligations = []decision.Obligation{{
			Kind: decision.ObligationRequireApproval,
			Approval: &decision.ApprovalRequirement{
				Approvers: []string{"subject:self"},
				Channel:   "whatsapp",
				Timeout:   180 * time.Second,
				OnTimeout: decision.OnTimeoutDeny,
			},
			Reason: "Driver withdrawal requires out-of-band confirmation",
		}}
	}
	return d
}

func writeChain(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "evidence.log")
	w, err := evidence.Open(path)
	if err != nil {
		t.Fatalf("evidence.Open: %v", err)
	}
	defer w.Close()

	for i, v := range []decision.Verdict{
		decision.VerdictRequireApproval,
		decision.VerdictAllow,
		decision.VerdictDeny,
	} {
		if _, err := w.Append(sampleDecision(i+1, v)); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	return path
}

// The verifier reimplements the canonical encoding on purpose: if it called the
// writer's own hashing code, a bug or a backdoor there would be invisible
// because the writer would simply agree with itself.
//
// This test is what makes that reimplementation trustworthy. It asserts the two
// independent implementations agree on real records. If they ever diverge, that
// is precisely the signal an independent verifier exists to produce.
func TestVerifierAgreesWithWriterOnRealRecords(t *testing.T) {
	path := writeChain(t)

	stored, err := evidence.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(stored) != 3 {
		t.Fatalf("expected 3 records, got %d", len(stored))
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	independent, err := readRecords(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("independent read: %v", err)
	}

	for i := range stored {
		writerHash := stored[i].ComputeHash()
		verifierHash := independent[i].recomputeHash()
		if writerHash != verifierHash {
			t.Fatalf("record %d: the writer and the independent verifier disagree\n  writer:   %s\n  verifier: %s",
				i+1, writerHash, verifierHash)
		}
		if writerHash != stored[i].Hash {
			t.Errorf("record %d: stored hash does not match the recomputed one", i+1)
		}
	}
}

func TestVerifyCommandAcceptsAnIntactChain(t *testing.T) {
	path := writeChain(t)

	var out bytes.Buffer
	if err := cmdVerify([]string{"-evidence", path}, &out); err != nil {
		t.Fatalf("verify failed on an intact chain: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "OK: 3 record(s)") {
		t.Errorf("unexpected output:\n%s", out.String())
	}
}

// Every alteration a tamperer might attempt must be caught by the standalone
// verifier, not only by the in-process one.
func TestVerifyCommandDetectsTampering(t *testing.T) {
	cases := map[string]func(recs []map[string]any) []map[string]any{
		"altered verdict": func(r []map[string]any) []map[string]any {
			r[1]["verdict"] = "ALLOW_WITH_OBLIGATIONS"
			return r
		},
		"altered parameter hash": func(r []map[string]any) []map[string]any {
			r[0]["parameters_hash"] = "tampered"
			return r
		},
		"altered risk score": func(r []map[string]any) []map[string]any {
			r[2]["risk_score"] = 0
			return r
		},
		"altered reason codes": func(r []map[string]any) []map[string]any {
			r[0]["reason_codes"] = []string{"POLICY.MATCH"}
			return r
		},
		"removed record": func(r []map[string]any) []map[string]any {
			return append(r[:1], r[2:]...)
		},
		"forged head": func(r []map[string]any) []map[string]any {
			return r[1:]
		},
	}

	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			path := writeChain(t)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			var recs []map[string]any
			for _, line := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
				var m map[string]any
				if err := json.Unmarshal([]byte(line), &m); err != nil {
					t.Fatal(err)
				}
				recs = append(recs, m)
			}

			var b strings.Builder
			for _, m := range mutate(recs) {
				enc, err := json.Marshal(m)
				if err != nil {
					t.Fatal(err)
				}
				b.Write(enc)
				b.WriteByte('\n')
			}
			tampered := filepath.Join(t.TempDir(), "tampered.log")
			if err := os.WriteFile(tampered, []byte(b.String()), 0o600); err != nil {
				t.Fatal(err)
			}

			var out bytes.Buffer
			if err := cmdVerify([]string{"-evidence", tampered}, &out); err == nil {
				t.Errorf("tampering (%s) was not detected:\n%s", name, out.String())
			}
		})
	}
}

func TestVerifyCommandOnMissingFile(t *testing.T) {
	var out bytes.Buffer
	if err := cmdVerify([]string{"-evidence", filepath.Join(t.TempDir(), "absent.log")}, &out); err == nil {
		t.Error("verify succeeded on a missing file")
	}
}
