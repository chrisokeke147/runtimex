package security_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/actioncontract"
	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/core/tool"
	"github.com/chrisokeke147/runtimex/internal/enforcement/evidence"
	"github.com/chrisokeke147/runtimex/internal/enforcement/pdp"
	"github.com/chrisokeke147/runtimex/internal/enforcement/policy"
	"github.com/chrisokeke147/runtimex/internal/enforcement/tools"
)

// benchEnv builds a PDP without the test-only helpers, so the benchmark
// measures the production path.
func benchEnv(b *testing.B) (*pdp.PDP, principal.Principal) {
	b.Helper()

	writer, err := evidence.Open(filepath.Join(b.TempDir(), "evidence.log"))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = writer.Close() })

	registry := tools.NewRegistry()
	if err := registry.Register(tenantTry, walletTool()); err != nil {
		b.Fatal(err)
	}
	for _, op := range []string{"balance", "withdraw", "transfer"} {
		if err := registry.Grant(tools.Grant{
			Tenant: tenantTry, AgentName: agentName, ToolName: "wallet", Operation: op,
		}); err != nil {
			b.Fatal(err)
		}
	}

	var packs []policy.Pack
	for _, rel := range []string{
		"policies/packs/try-wallet/pack.yaml",
		"policies/core/untrusted-content.yaml",
	} {
		data := mustReadFile(b, repoPath(b, rel))
		p, err := policy.ParsePack(data)
		if err != nil {
			b.Fatal(err)
		}
		packs = append(packs, p)
	}
	engine, err := policy.NewEngine(packs...)
	if err != nil {
		b.Fatal(err)
	}

	decider, err := pdp.New(pdp.Options{
		Registry: registry, Engine: engine, Evidence: writer,
		Approvals: pdp.NewMemoryApprovals(),
	})
	if err != nil {
		b.Fatal(err)
	}

	p := principal.Principal{
		Tenant:          tenantTry,
		Agent:           principal.Agent{ID: "agt_1", Name: agentName, Version: agentVersion},
		Subject:         &principal.Subject{ID: driverID, Type: "user", Role: "driver"},
		Session:         "ses_1",
		AssertionSource: principal.AssertionSourceRuntimeXVerified,
	}
	return decider, p
}

func benchContract(b *testing.B, p principal.Principal, operation, params string) actioncontract.ActionContract {
	b.Helper()
	pm, err := actioncontract.ParametersFromJSON([]byte(params))
	if err != nil {
		b.Fatal(err)
	}
	ac, err := actioncontract.New(
		actioncontract.ID("act_"+pdp.NewNonce()), p,
		tool.ID("tl_wallet"), "wallet", operation,
		actioncontract.Resource{Type: "wallet", ID: "wallet-083"},
		pm, time.Now(), 5*time.Minute, pdp.NewNonce(),
	)
	if err != nil {
		b.Fatal(err)
	}
	ac.Context.Environment = "production"
	return ac
}

// BenchmarkDecideFullPipeline measures the complete production path: contract
// validation, hash verification, replay check, tool resolution, risk scoring,
// Cedar evaluation, decision assembly, and a durable fsync'd evidence write.
//
// The fsync dominates, and that is the correct trade for P0: evidence is
// written before a permitting verdict is returned, so a crash cannot leave an
// executed action unrecorded. Batched group-commit is the scaling lever when
// throughput demands it, and it trades exactly this durability guarantee.
func BenchmarkDecideFullPipeline(b *testing.B) {
	decider, p := benchEnv(b)
	ctx := context.Background()

	contracts := make([]actioncontract.ActionContract, b.N)
	for i := range contracts {
		contracts[i] = benchContract(b, p, "withdraw",
			`{"amount_minor":24000000,"account_number":"0123456789","currency":"NGN"}`)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := decider.Decide(ctx, contracts[i]); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkDecideDeniedEarly measures the fast rejection path, which is what an
// attacker under a flood of replayed or malformed requests actually hits.
func BenchmarkDecideDeniedEarly(b *testing.B) {
	decider, p := benchEnv(b)
	ctx := context.Background()

	contracts := make([]actioncontract.ActionContract, b.N)
	for i := range contracts {
		// An unregistered tool: rejected at resolution, before policy runs.
		pm, err := actioncontract.ParametersFromJSON([]byte(`{}`))
		if err != nil {
			b.Fatal(err)
		}
		ac, err := actioncontract.New(
			actioncontract.ID("act_"+pdp.NewNonce()), p,
			tool.ID("tl_x"), "payments", "create",
			actioncontract.Resource{}, pm, time.Now(), 5*time.Minute, pdp.NewNonce())
		if err != nil {
			b.Fatal(err)
		}
		contracts[i] = ac
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := decider.Decide(ctx, contracts[i]); err != nil {
			b.Fatal(err)
		}
	}
}

func mustReadFile(tb testing.TB, path string) []byte {
	tb.Helper()
	b, err := readFileBytes(path)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}
