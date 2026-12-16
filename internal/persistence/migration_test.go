package persistence_test

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/chrisokeke147/runtimex/internal/enforcement/identity"
	"github.com/chrisokeke147/runtimex/internal/persistence"

	_ "modernc.org/sqlite"
)

func TestSubjectContactRoundTrip(t *testing.T) {
	db, err := persistence.Open(filepath.Join(t.TempDir(), "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	dir := identity.NewDirectoryWithBackend(db.IdentityBackend())
	if err := dir.AddSubject(tenantA, identity.Subject{ID: "u1", Type: "user", Role: "driver", Contact: "+12025550183"}); err != nil {
		t.Fatal(err)
	}
	if n, ok := dir.Contact(tenantA, "u1"); !ok || n != "+12025550183" {
		t.Fatalf("contact = %q, %v", n, ok)
	}
	// Tenancy is a property of the storage: the same id in another tenant has
	// no contact.
	if _, ok := dir.Contact(tenantB, "u1"); ok {
		t.Fatal("contact leaked across tenants")
	}
}

func TestPendingApprovalPreservesSubject(t *testing.T) {
	db, _ := persistence.Open(filepath.Join(t.TempDir(), "p.db"))
	defer db.Close()
	r := sampleRequest("req_s")
	r.Subject = "usr_083"
	if err := db.PendingApprovalStore().Put(r); err != nil {
		t.Fatal(err)
	}
	got, ok, err := db.PendingApprovalStore().Get("req_s")
	if err != nil || !ok || got.Subject != "usr_083" {
		t.Fatalf("subject not preserved: %+v ok=%v err=%v", got, ok, err)
	}
}

// A database created by an earlier build has subjects without a contact column
// and pending_approvals without a subject column. Open must add them in place,
// keep the existing rows, and be safe to run again.
func TestOpenMigratesOlderSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`CREATE TABLE subjects (tenant TEXT NOT NULL, id TEXT NOT NULL, type TEXT NOT NULL, role TEXT NOT NULL, PRIMARY KEY (tenant, id))`,
		`INSERT INTO subjects VALUES ('ten_a', 'legacy', 'user', 'driver')`,
		`CREATE TABLE pending_approvals (id TEXT PRIMARY KEY, tenant TEXT NOT NULL, parameters_hash TEXT NOT NULL, channel TEXT NOT NULL, approvers TEXT NOT NULL, summary TEXT NOT NULL, expires_at_ns INTEGER NOT NULL)`,
	} {
		if _, err := raw.Exec(stmt); err != nil {
			t.Fatalf("seed old schema: %v", err)
		}
	}
	raw.Close()

	for i := 0; i < 2; i++ { // twice: the migration must be idempotent
		db, err := persistence.Open(path)
		if err != nil {
			t.Fatalf("open #%d: %v", i+1, err)
		}
		dir := identity.NewDirectoryWithBackend(db.IdentityBackend())
		k := identity.Key{Class: identity.KeyClassDataPlane, Tenant: tenantA, AgentName: "a", AgentVersion: "1"}
		_ = dir.AddKey("rtx_migration_key_0000", k)
		key, _ := dir.Authenticate("rtx_migration_key_0000")
		if p := dir.Resolve(key, "legacy", ""); p.Subject == nil || p.Subject.Role != "driver" {
			t.Fatalf("open #%d: legacy subject lost: %+v", i+1, p.Subject)
		}
		if _, ok := dir.Contact(tenantA, "legacy"); ok {
			t.Fatalf("open #%d: legacy subject gained a contact from nowhere", i+1)
		}
		r := sampleRequest("req_after_migration")
		r.Subject = "legacy"
		if err := db.PendingApprovalStore().Put(r); err != nil {
			t.Fatalf("open #%d: pending store unusable after migration: %v", i+1, err)
		}
		db.Close()
	}
}
