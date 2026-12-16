// Package security_test exercises RuntimeX end to end through the same
// interfaces a real deployment uses.
//
// Nothing here stubs a security decision. Every test drives the real registry,
// the real Cedar engine compiled from the packs that ship, the real evidence
// writer backed by a real file, and where relevant the real HTTP gateway. A
// test that mocked the verdict would prove only that the mock works.
package security_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/core/tool"
	"github.com/chrisokeke147/runtimex/internal/enforcement/evidence"
	"github.com/chrisokeke147/runtimex/internal/enforcement/identity"
	"github.com/chrisokeke147/runtimex/internal/enforcement/inspect"
	"github.com/chrisokeke147/runtimex/internal/enforcement/pdp"
	"github.com/chrisokeke147/runtimex/internal/enforcement/policy"
	"github.com/chrisokeke147/runtimex/internal/enforcement/tools"
)

const (
	tenantTry   = principal.TenantID("ten_try")
	tenantOther = principal.TenantID("ten_other")

	agentName    = "try-wallet-agent"
	agentVersion = "1.4.2"

	driverID  = "usr_083"
	riderID   = "usr_211"
	unknownID = "usr_999"

	agentKey    = "rtx_test_agent_0000000000000000"
	operatorKey = "rtx_test_operator_0000000000000"
	otherKey    = "rtx_test_other_00000000000000000"
)

// env is a fully wired RuntimeX instance backed by real components.
type env struct {
	t            *testing.T
	registry     *tools.Registry
	dir          *identity.Directory
	engine       *policy.Engine
	approvals    *pdp.MemoryApprovals
	pdp          *pdp.PDP
	writer       *evidence.Writer
	evidencePath string
}

func repoPath(t testing.TB, rel string) string {
	t.Helper()
	return filepath.Join("..", "..", rel)
}

func loadEngine(t testing.TB) *policy.Engine {
	t.Helper()
	var packs []policy.Pack
	for _, rel := range []string{
		"policies/packs/try-wallet/pack.yaml",
		"policies/core/untrusted-content.yaml",
	} {
		data, err := os.ReadFile(repoPath(t, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		p, err := policy.ParsePack(data)
		if err != nil {
			t.Fatalf("parse %s: %v", rel, err)
		}
		packs = append(packs, p)
	}
	e, err := policy.NewEngine(packs...)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return e
}

func walletTool() tool.Tool {
	return tool.Tool{
		ID:     "tl_wallet",
		Name:   "wallet",
		Source: "internal://try/wallet",
		Status: tool.StatusActive,
		Manifest: tool.Manifest{
			ToolName:    "wallet",
			Description: "Wallet balance, top-up and withdrawal operations.",
			Operations: []tool.Operation{
				{
					Name: "balance", Description: "Read the current wallet balance.",
					Sensitivity: tool.SensitivityLow, Reversibility: tool.ReversibilityReversible,
				},
				{
					Name: "withdraw", Description: "Withdraw funds to a bank account.",
					Sensitivity: tool.SensitivityCritical, Reversibility: tool.ReversibilityIrreversible,
				},
				{
					Name: "transfer", Description: "Transfer funds to another account.",
					Sensitivity: tool.SensitivityCritical, Reversibility: tool.ReversibilityIrreversible,
				},
			},
		},
	}
}

// newEnv builds a complete RuntimeX with the customer-zero scenario seeded.
func newEnv(t *testing.T) *env {
	t.Helper()

	path := filepath.Join(t.TempDir(), "evidence.log")
	writer, err := evidence.Open(path)
	if err != nil {
		t.Fatalf("evidence.Open: %v", err)
	}
	t.Cleanup(func() { _ = writer.Close() })

	registry := tools.NewRegistry()
	if err := registry.Register(tenantTry, walletTool()); err != nil {
		t.Fatalf("register wallet: %v", err)
	}
	// A second tenant with the same tool, used by the isolation tests.
	if err := registry.Register(tenantOther, walletTool()); err != nil {
		t.Fatalf("register wallet for other tenant: %v", err)
	}
	for _, op := range []string{"balance", "withdraw", "transfer"} {
		for _, ten := range []principal.TenantID{tenantTry, tenantOther} {
			if err := registry.Grant(tools.Grant{
				Tenant: ten, AgentName: agentName, ToolName: "wallet", Operation: op,
			}); err != nil {
				t.Fatalf("grant: %v", err)
			}
		}
	}

	dir := identity.NewDirectory()
	must(t, dir.AddKey(agentKey, identity.Key{
		Class: identity.KeyClassDataPlane, Tenant: tenantTry,
		AgentID: "agt_try_wallet", AgentName: agentName, AgentVersion: agentVersion,
	}))
	must(t, dir.AddKey(operatorKey, identity.Key{
		Class: identity.KeyClassControlPlane, Tenant: tenantTry,
		AgentID: "agt_operator", AgentName: "operator", AgentVersion: "1.0.0",
	}))
	must(t, dir.AddKey(otherKey, identity.Key{
		Class: identity.KeyClassDataPlane, Tenant: tenantOther,
		AgentID: "agt_other", AgentName: agentName, AgentVersion: agentVersion,
	}))
	must(t, dir.AddSubject(tenantTry, identity.Subject{ID: driverID, Type: "user", Role: "driver", Contact: driverContact}))
	must(t, dir.AddSubject(tenantTry, identity.Subject{ID: riderID, Type: "user", Role: "rider"}))
	// tenantOther has a subject with the SAME id but a different role, which is
	// how the isolation tests detect a directory that ignores tenancy.
	must(t, dir.AddSubject(tenantOther, identity.Subject{ID: driverID, Type: "user", Role: "rider", Contact: otherTenantContact}))

	engine := loadEngine(t)
	approvals := pdp.NewMemoryApprovals()

	decider, err := pdp.New(pdp.Options{
		Registry:  registry,
		Engine:    engine,
		Evidence:  writer,
		Approvals: approvals,
		Inspector: inspect.New(),
	})
	if err != nil {
		t.Fatalf("pdp.New: %v", err)
	}

	return &env{
		t: t, registry: registry, dir: dir, engine: engine,
		approvals: approvals, pdp: decider, writer: writer, evidencePath: path,
	}
}

// records reads the evidence chain from disk.
func (e *env) records() []evidence.Record {
	e.t.Helper()
	recs, err := evidence.ReadFile(e.evidencePath)
	if err != nil {
		e.t.Fatalf("read evidence: %v", err)
	}
	return recs
}

// verifyChain asserts the on-disk chain is intact.
func (e *env) verifyChain() {
	e.t.Helper()
	if err := evidence.Verify(e.records()); err != nil {
		e.t.Fatalf("evidence chain failed verification: %v", err)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
}

// fixedClock returns a deterministic clock for expiry tests.
func fixedClock(at time.Time) func() time.Time {
	return func() time.Time { return at }
}
