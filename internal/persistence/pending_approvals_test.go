package persistence_test

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/chrisokeke147/runtimex/internal/enforcement/approvals"
	"github.com/chrisokeke147/runtimex/internal/persistence"
)

func sampleRequest(id string) approvals.Request {
	return approvals.Request{
		ID:             id,
		Tenant:         tenantA,
		ParametersHash: "phash-" + id,
		Channel:        "whatsapp",
		Approvers:      []string{"subject:self", "role:finance"},
		Summary:        "withdraw 240000",
		// Truncated to microseconds so the round-trip through Unix-nanos and back
		// compares equal regardless of monotonic-clock stripping.
		ExpiresAt: time.Now().Add(3 * time.Minute).UTC().Truncate(time.Microsecond),
	}
}

func TestPendingApprovalRoundTrip(t *testing.T) {
	db, err := persistence.Open(filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := db.PendingApprovalStore()

	in := sampleRequest("req_1")
	if err := store.Put(in); err != nil {
		t.Fatalf("put: %v", err)
	}
	got, ok, err := store.Get("req_1")
	if err != nil || !ok {
		t.Fatalf("get: ok=%v err=%v", ok, err)
	}
	if got.Tenant != in.Tenant || got.ParametersHash != in.ParametersHash ||
		got.Channel != in.Channel || got.Summary != in.Summary {
		t.Errorf("round-tripped request differs: %+v vs %+v", got, in)
	}
	if len(got.Approvers) != 2 || got.Approvers[0] != "subject:self" {
		t.Errorf("approvers not preserved: %v", got.Approvers)
	}
	if !got.ExpiresAt.Equal(in.ExpiresAt) {
		t.Errorf("expiry differs: %v vs %v", got.ExpiresAt, in.ExpiresAt)
	}
}

func TestPendingApprovalMissingIsNotAnError(t *testing.T) {
	db, _ := persistence.Open(filepath.Join(t.TempDir(), "p.db"))
	defer db.Close()
	_, ok, err := db.PendingApprovalStore().Get("nope")
	if err != nil {
		t.Fatalf("missing get should not error: %v", err)
	}
	if ok {
		t.Fatal("missing request reported as found")
	}
}

func TestPendingApprovalDeleteIsIdempotent(t *testing.T) {
	db, _ := persistence.Open(filepath.Join(t.TempDir(), "p.db"))
	defer db.Close()
	store := db.PendingApprovalStore()
	_ = store.Put(sampleRequest("req_1"))
	if err := store.Delete("req_1"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	// Second delete of an absent row must be harmless.
	if err := store.Delete("req_1"); err != nil {
		t.Fatalf("double delete errored: %v", err)
	}
	if _, ok, _ := store.Get("req_1"); ok {
		t.Fatal("request still present after delete")
	}
}

// The property the whole change exists for: a pending request written before a
// restart is still resolvable after one.
func TestPendingApprovalSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.db")

	db1, err := persistence.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := db1.PendingApprovalStore().Put(sampleRequest("req_boot")); err != nil {
		t.Fatal(err)
	}
	db1.Close()

	db2, err := persistence.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	got, ok, err := db2.PendingApprovalStore().Get("req_boot")
	if err != nil || !ok {
		t.Fatalf("pending request lost across restart: ok=%v err=%v", ok, err)
	}
	if got.ParametersHash != "phash-req_boot" {
		t.Errorf("wrong request recovered: %+v", got)
	}
}

func TestPendingApprovalDeleteExpiredPrunesOnlyExpired(t *testing.T) {
	db, _ := persistence.Open(filepath.Join(t.TempDir(), "p.db"))
	defer db.Close()
	store := db.PendingApprovalStore()

	now := time.Now().UTC()
	expired := sampleRequest("old")
	expired.ExpiresAt = now.Add(-1 * time.Minute)
	live := sampleRequest("new")
	live.ExpiresAt = now.Add(1 * time.Minute)
	_ = store.Put(expired)
	_ = store.Put(live)

	n, err := store.DeleteExpired(now)
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected 1 pruned, got %d", n)
	}
	if _, ok, _ := store.Get("old"); ok {
		t.Error("expired request survived prune")
	}
	if _, ok, _ := store.Get("new"); !ok {
		t.Error("live request was wrongly pruned")
	}
}
