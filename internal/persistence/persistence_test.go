package persistence_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/chrisokeke147/runtimex/internal/core/decision"
	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/core/tool"
	"github.com/chrisokeke147/runtimex/internal/enforcement/credentials"
	"github.com/chrisokeke147/runtimex/internal/enforcement/identity"
	"github.com/chrisokeke147/runtimex/internal/enforcement/tools"
	"github.com/chrisokeke147/runtimex/internal/persistence"
)

const (
	tenantA = principal.TenantID("ten_a")
	tenantB = principal.TenantID("ten_b")
)

func openTemp(t *testing.T) (string, *persistence.DB) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "runtimex.db")
	db, err := persistence.Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return path, db
}

func walletTool() tool.Tool {
	m := tool.Manifest{
		ToolName:    "wallet",
		Description: "Wallet ops.",
		Operations: []tool.Operation{
			{Name: "withdraw", Sensitivity: tool.SensitivityCritical, Reversibility: tool.ReversibilityIrreversible},
		},
	}
	m.Digest = m.ComputeDigest()
	return tool.Tool{ID: "tl_wallet", Name: "wallet", Source: "internal://wallet", Status: tool.StatusActive, Manifest: m}
}

// State written before a restart must be present after it. This is the whole
// reason the persistence layer exists.
func TestStateSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtimex.db")

	// First "process": write registry, grant, key, subject, secret, approval.
	db1, err := persistence.Open(path)
	if err != nil {
		t.Fatalf("open 1: %v", err)
	}
	reg1 := tools.NewRegistryWithBackend(db1.ToolBackend())
	if err := reg1.Register(tenantA, walletTool()); err != nil {
		t.Fatal(err)
	}
	if err := reg1.Grant(tools.Grant{Tenant: tenantA, AgentName: "agent", ToolName: "wallet", Operation: "withdraw"}); err != nil {
		t.Fatal(err)
	}
	dir1 := identity.NewDirectoryWithBackend(db1.IdentityBackend())
	if err := dir1.AddKey("rtx_test_key_000000000000000000", identity.Key{
		Class: identity.KeyClassDataPlane, Tenant: tenantA,
		AgentID: "agt", AgentName: "agent", AgentVersion: "1.0.0",
	}); err != nil {
		t.Fatal(err)
	}
	if err := dir1.AddSubject(tenantA, identity.Subject{ID: "usr_1", Type: "user", Role: "driver"}); err != nil {
		t.Fatal(err)
	}
	if err := db1.SecretStore().Enroll(tenantA, "wallet", "downstream-secret"); err != nil {
		t.Fatal(err)
	}
	if err := db1.ApprovalStore().Approve(tenantA, "hash-abc"); err != nil {
		t.Fatal(err)
	}
	_ = db1.Close()

	// Second "process": reopen the same file and read everything back.
	db2, err := persistence.Open(path)
	if err != nil {
		t.Fatalf("open 2: %v", err)
	}
	defer db2.Close()

	reg2 := tools.NewRegistryWithBackend(db2.ToolBackend())
	p := principal.Principal{
		Tenant: tenantA, Agent: principal.Agent{ID: "agt", Name: "agent", Version: "1.0.0"},
		AssertionSource: principal.AssertionSourceRuntimeXVerified,
	}
	if _, _, err := reg2.Resolve(p, "wallet", "withdraw"); err != nil {
		t.Errorf("registry state did not survive restart: %v", err)
	}

	dir2 := identity.NewDirectoryWithBackend(db2.IdentityBackend())
	if _, err := dir2.Authenticate("rtx_test_key_000000000000000000"); err != nil {
		t.Errorf("api key did not survive restart: %v", err)
	}
	resolved := dir2.Resolve(mustKey(t, dir2), "usr_1", "s")
	if role, ok := resolved.TrustedSubjectRole(); !ok || role != "driver" {
		t.Errorf("subject did not survive restart: role=%q ok=%v", role, ok)
	}

	if !db2.SecretStore().Enrolled(tenantA, "wallet") {
		t.Error("secret enrollment did not survive restart")
	}
	if sec, err := db2.SecretStore().Secret(tenantA, "wallet"); err != nil || sec != "downstream-secret" {
		t.Errorf("secret value did not survive restart: %q %v", sec, err)
	}
	if !db2.ApprovalStore().Granted(tenantA, "hash-abc") {
		t.Error("approval did not survive restart")
	}
}

func mustKey(t *testing.T, dir *identity.Directory) identity.Key {
	t.Helper()
	k, err := dir.Authenticate("rtx_test_key_000000000000000000")
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	return k
}

// Tenant scoping is enforced by the storage itself. These assertions run
// against the real database, because a backend that ignored the tenant column
// would be a cross-tenant defect no amount of correct policy could catch.
func TestStorageTenantIsolation(t *testing.T) {
	_, db := openTemp(t)

	tb := db.ToolBackend()
	if err := tb.PutTool(tenantA, walletTool()); err != nil {
		t.Fatal(err)
	}

	// Tenant B cannot see tenant A's tool.
	if _, ok, _ := tb.GetTool(tenantB, "wallet"); ok {
		t.Error("tenant B read tenant A's tool")
	}
	if _, ok, _ := tb.GetTool(tenantA, "wallet"); !ok {
		t.Error("tenant A cannot read its own tool")
	}

	// Grants are tenant-scoped.
	gA := tools.Grant{Tenant: tenantA, AgentName: "agent", ToolName: "wallet", Operation: "withdraw"}
	gB := tools.Grant{Tenant: tenantB, AgentName: "agent", ToolName: "wallet", Operation: "withdraw"}
	if err := tb.PutGrant(gA); err != nil {
		t.Fatal(err)
	}
	if has, _ := tb.HasGrant(gB); has {
		t.Error("a grant leaked across tenants")
	}
	if has, _ := tb.HasGrant(gA); !has {
		t.Error("tenant A's own grant is missing")
	}

	// Subjects: the same id in two tenants resolves to different rows.
	ib := db.IdentityBackend()
	if err := ib.PutSubject(tenantA, identity.Subject{ID: "usr_1", Type: "user", Role: "driver"}); err != nil {
		t.Fatal(err)
	}
	if err := ib.PutSubject(tenantB, identity.Subject{ID: "usr_1", Type: "user", Role: "rider"}); err != nil {
		t.Fatal(err)
	}
	sA, _, _ := ib.GetSubject(tenantA, "usr_1")
	sB, _, _ := ib.GetSubject(tenantB, "usr_1")
	if sA.Role != "driver" || sB.Role != "rider" {
		t.Errorf("subject rows crossed tenants: A=%q B=%q", sA.Role, sB.Role)
	}

	// Secrets are tenant-scoped.
	ss := db.SecretStore()
	if err := ss.Enroll(tenantA, "wallet", "secret-a"); err != nil {
		t.Fatal(err)
	}
	if ss.Enrolled(tenantB, "wallet") {
		t.Error("a secret enrollment leaked across tenants")
	}

	// Approvals are tenant-scoped.
	as := db.ApprovalStore()
	if err := as.Approve(tenantA, "hash-1"); err != nil {
		t.Fatal(err)
	}
	if as.Granted(tenantB, "hash-1") {
		t.Error("an approval leaked across tenants")
	}
}

// The durable backends must behave identically to the in-memory ones on the
// resolution gates, or swapping storage would change an enforcement decision.
func TestDurableRegistryEnforcesSameGates(t *testing.T) {
	_, db := openTemp(t)
	reg := tools.NewRegistryWithBackend(db.ToolBackend())

	if err := reg.Register(tenantA, walletTool()); err != nil {
		t.Fatal(err)
	}
	p := principal.Principal{
		Tenant: tenantA, Agent: principal.Agent{ID: "agt", Name: "agent", Version: "1.0.0"},
		AssertionSource: principal.AssertionSourceRuntimeXVerified,
	}

	// No grant yet: capability missing.
	if _, _, err := reg.Resolve(p, "wallet", "withdraw"); err == nil {
		t.Error("resolve succeeded without a grant")
	}

	// Grant, then it resolves.
	_ = reg.Grant(tools.Grant{Tenant: tenantA, AgentName: "agent", ToolName: "wallet", Operation: "withdraw"})
	if _, _, err := reg.Resolve(p, "wallet", "withdraw"); err != nil {
		t.Errorf("resolve failed after grant: %v", err)
	}

	// Quarantine sits below policy: a quarantined tool is unusable.
	if err := reg.Quarantine(tenantA, "wallet"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := reg.Resolve(p, "wallet", "withdraw"); err == nil {
		t.Error("a quarantined tool resolved")
	}
}

// A durable secret store must still refuse a non-permitting decision through the
// EnforcingBroker — persistence changes where the secret lives, not the
// withholding property.
func TestDurableSecretStoreDoesNotBypassBroker(t *testing.T) {
	_, db := openTemp(t)
	ss := db.SecretStore()
	if err := ss.Enroll(tenantA, "wallet", "secret"); err != nil {
		t.Fatal(err)
	}
	broker := credentials.EnforcingBroker{Store: ss}
	if _, err := broker.Issue(context.TODO(), denyDecision(), 0); err == nil {
		t.Error("broker issued a capability for a denied decision from a durable store")
	}
}

func denyDecision() decision.Decision {
	return decision.Decision{
		ID: "dec_1", Tenant: tenantA, ToolName: "wallet", Operation: "withdraw",
		Verdict: decision.VerdictDeny,
	}
}
