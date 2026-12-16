package security_test

import (
	"io"
	"log/slog"
	"net/http/httptest"
	"testing"

	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/enforcement/credentials"
	"github.com/chrisokeke147/runtimex/internal/enforcement/gateway"
)

// tenantUpstreams routes by tenant, as the production resolver does.
type tenantUpstreams map[principal.TenantID]credentials.Upstream

func (m tenantUpstreams) Upstream(t principal.TenantID, tool string) (credentials.Upstream, bool) {
	if tool != "wallet" {
		return nil, false
	}
	up, ok := m[t]
	return up, ok
}

// Two tenants each have a tool named "wallet" pointing at different providers.
// A brokered credential must go only to its own tenant's provider: routing by
// tool name alone would hand one tenant's secret to the other's endpoint.
func TestExecutionIsRoutedPerTenant(t *testing.T) {
	base := newEnv(t)

	store := credentials.NewStaticStore()
	must(t, store.Enroll(tenantTry, "wallet", "secret-for-try"))
	must(t, store.Enroll(tenantOther, "wallet", "secret-for-other"))
	tryRail, otherRail := &recordingUpstream{}, &recordingUpstream{}

	srv, err := gateway.New(gateway.Options{
		Directory:        base.dir,
		PDP:              base.pdp,
		Broker:           credentials.EnforcingBroker{Store: store},
		Store:            store,
		UpstreamResolver: tenantUpstreams{tenantTry: tryRail, tenantOther: otherRail},
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	body := `{"tool":"wallet","operation":"balance","parameters":{},"subject_id":"` + driverID + `"}`

	if status, out := execute(t, ts, agentKey, body); status != 200 || out["executed"] != true {
		t.Fatalf("try tenant execute: %d %v", status, out)
	}
	if status, out := execute(t, ts, otherKey, body); status != 200 || out["executed"] != true {
		t.Fatalf("other tenant execute: %d %v", status, out)
	}

	tryCalls, tryCred, _ := tryRail.snapshot()
	otherCalls, otherCred, _ := otherRail.snapshot()
	if tryCalls != 1 || tryCred != "secret-for-try" {
		t.Errorf("try rail: %d call(s) with %q", tryCalls, tryCred)
	}
	if otherCalls != 1 || otherCred != "secret-for-other" {
		t.Errorf("other rail: %d call(s) with %q", otherCalls, otherCred)
	}
}

// A tenant with no configured endpoint is refused, even though another tenant
// has one for a tool of the same name.
func TestNoUpstreamForTenantIsRefused(t *testing.T) {
	base := newEnv(t)
	store := credentials.NewStaticStore()
	must(t, store.Enroll(tenantOther, "wallet", "secret-for-other"))
	otherRail := &recordingUpstream{}

	srv, err := gateway.New(gateway.Options{
		Directory: base.dir, PDP: base.pdp,
		Broker: credentials.EnforcingBroker{Store: store}, Store: store,
		UpstreamResolver: tenantUpstreams{tenantTry: &recordingUpstream{}},
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// tenantOther is enrolled but has no endpoint of its own.
	body := `{"tool":"wallet","operation":"balance","parameters":{},"subject_id":"` + driverID + `"}`
	status, _ := execute(t, ts, otherKey, body)
	if status != 409 {
		t.Fatalf("status = %d, want 409 no_upstream", status)
	}
	if calls, _, _ := otherRail.snapshot(); calls != 0 {
		t.Fatal("an upstream was called for a tenant with no endpoint")
	}
}
