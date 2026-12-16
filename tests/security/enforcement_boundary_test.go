package security_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/actioncontract"
	"github.com/chrisokeke147/runtimex/internal/core/decision"
	"github.com/chrisokeke147/runtimex/internal/enforcement/credentials"
	"github.com/chrisokeke147/runtimex/internal/enforcement/gateway"
)

// The brokered credential the tests enroll. Any real deployment would move a
// production rail secret here; the point is that it lives in RuntimeX, not the
// agent.
const walletSecret = "downstream-wallet-secret-key"

// recordingUpstream stands in for a real payment rail. It records the
// credential it was handed and the parameters it received, so a test can assert
// the credential was the brokered one and never an agent-supplied value.
type recordingUpstream struct {
	mu         sync.Mutex
	calls      int
	lastCred   string
	lastParams string
}

func (u *recordingUpstream) Call(_ context.Context, ac actioncontract.ActionContract, cred string) (credentials.Result, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.calls++
	u.lastCred = cred
	u.lastParams = string(ac.Parameters.Raw())
	return credentials.Result{Status: 200, Body: []byte(`{"ok":true}`)}, nil
}

func (u *recordingUpstream) snapshot() (int, string, string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.calls, u.lastCred, u.lastParams
}

// enforcingEnv wires the full enforcing stack: an enrolled wallet secret, an
// EnforcingBroker over a StaticStore, and a recording upstream.
type enforcingEnv struct {
	*env
	store    *credentials.StaticStore
	upstream *recordingUpstream
	server   *httptest.Server
}

func newEnforcingEnv(t *testing.T) *enforcingEnv {
	t.Helper()
	base := newEnv(t)

	store := credentials.NewStaticStore()
	if err := store.Enroll(tenantTry, "wallet", walletSecret); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	up := &recordingUpstream{}

	srv, err := gateway.New(gateway.Options{
		Directory: base.dir,
		PDP:       base.pdp,
		Broker:    credentials.EnforcingBroker{Store: store},
		Store:     store,
		Upstreams: map[string]credentials.Upstream{"wallet": up},
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	return &enforcingEnv{env: base, store: store, upstream: up, server: ts}
}

func execute(t *testing.T, ts *httptest.Server, key, body string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/v1/execute", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	raw, _ := io.ReadAll(resp.Body)
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return resp.StatusCode, out
}

// -----------------------------------------------------------------------------
// The enforcement proof
// -----------------------------------------------------------------------------

// A denied action never reaches the upstream, and no credential is brokered.
// This is the line between advisory and enforcement: the agent holds no wallet
// secret, so a DENY leaves it with nothing to proceed with.
func TestEnforcedDenyWithholdsCredentialAndCall(t *testing.T) {
	e := newEnforcingEnv(t)

	status, body := execute(t, e.server, agentKey,
		`{"tool":"wallet","operation":"withdraw","parameters":{"amount_minor":24000000},"subject_id":"`+riderID+`"}`)

	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if body["verdict"] != "DENY" {
		t.Errorf("verdict = %v, want DENY", body["verdict"])
	}
	if body["executed"] != false {
		t.Errorf("executed = %v, want false", body["executed"])
	}

	calls, cred, _ := e.upstream.snapshot()
	if calls != 0 {
		t.Errorf("upstream was called %d times on a DENY", calls)
	}
	if cred != "" {
		t.Errorf("a credential was brokered for a denied action: %q", cred)
	}
}

// A pending (approval-required) action also withholds the credential. The
// verdict blocks, and there is nothing for the agent to fall back on.
func TestEnforcedApprovalRequiredWithholdsCredential(t *testing.T) {
	e := newEnforcingEnv(t)

	status, body := execute(t, e.server, agentKey,
		`{"tool":"wallet","operation":"withdraw","parameters":{"amount_minor":24000000},"subject_id":"`+driverID+`"}`)

	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if body["verdict"] != "REQUIRE_APPROVAL" {
		t.Errorf("verdict = %v, want REQUIRE_APPROVAL", body["verdict"])
	}
	if body["executed"] != false {
		t.Errorf("executed = %v, want false", body["executed"])
	}
	if calls, _, _ := e.upstream.snapshot(); calls != 0 {
		t.Errorf("upstream was called %d times on a pending action", calls)
	}
}

// An approved action executes, and the upstream receives the brokered
// credential — the one RuntimeX holds, never anything the agent supplied. The
// agent has no wallet secret of its own to send.
func TestEnforcedApprovedActionUsesBrokeredCredential(t *testing.T) {
	e := newEnforcingEnv(t)

	// Approve, keyed to the exact parameters, the way the out-of-band channel
	// would once it confirmed.
	ac := e.contract(t, agentKey, driverID, "withdraw", `{"amount_minor":24000000}`)
	e.approvals.Approve(tenantTry, ac.ParametersHash)

	status, body := execute(t, e.server, agentKey,
		`{"tool":"wallet","operation":"withdraw","parameters":{"amount_minor":24000000},"subject_id":"`+driverID+`"}`)

	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200: %v", status, body)
	}
	if body["executed"] != true {
		t.Fatalf("executed = %v, want true (%v)", body["executed"], body)
	}
	if body["brokered"] != true {
		t.Error("the response does not report the credential as brokered")
	}

	calls, cred, params := e.upstream.snapshot()
	if calls != 1 {
		t.Fatalf("upstream call count = %d, want 1", calls)
	}
	if cred != walletSecret {
		t.Errorf("upstream received %q, want the brokered secret", cred)
	}
	// The redaction obligation on approved withdrawals must have been applied
	// before the call: the account number is gone from what the upstream saw.
	if strings.Contains(params, "account_number") {
		t.Errorf("a redact obligation was not applied before the call: %s", params)
	}
}

// A constraint obligation caps the value the upstream receives, even though the
// decision attests to the original amount.
func TestEnforcedConstraintCapsForwardedValue(t *testing.T) {
	e := newEnforcingEnv(t)

	// 60,000,000 is under the absolute ceiling (100,000,000) but over the
	// approved-withdrawal cap (50,000,000).
	ac := e.contract(t, agentKey, driverID, "withdraw", `{"amount_minor":60000000}`)
	e.approvals.Approve(tenantTry, ac.ParametersHash)

	status, body := execute(t, e.server, agentKey,
		`{"tool":"wallet","operation":"withdraw","parameters":{"amount_minor":60000000},"subject_id":"`+driverID+`"}`)

	if status != http.StatusOK || body["executed"] != true {
		t.Fatalf("expected an executed action, got status %d: %v", status, body)
	}
	_, _, params := e.upstream.snapshot()
	if !strings.Contains(params, "50000000") {
		t.Errorf("the amount was not capped to 50000000 before the call: %s", params)
	}
	if strings.Contains(params, "60000000") {
		t.Errorf("the original uncapped amount reached the upstream: %s", params)
	}
}

// A tool RuntimeX holds no secret for is not executed here. The honest answer is
// that enforcement is not configured for it, returned distinctly rather than
// silently falling back to an agent credential.
func TestUnenrolledToolIsNotEnforced(t *testing.T) {
	e := newEnforcingEnv(t)

	// "ledger" is a tool RuntimeX holds no secret for. The enrollment check runs
	// before policy, so an unenrolled tool is refused here regardless of whether
	// it is even registered.
	status, body := execute(t, e.server, agentKey,
		`{"tool":"ledger","operation":"read","parameters":{},"subject_id":"`+driverID+`"}`)

	if status != http.StatusConflict {
		t.Fatalf("status = %d, want 409 for an unenrolled tool", status)
	}
	if errCode(body) != "tool_not_enrolled" {
		t.Errorf("error code = %q, want tool_not_enrolled", errCode(body))
	}
	if calls, _, _ := e.upstream.snapshot(); calls != 0 {
		t.Errorf("upstream was called for an unenrolled tool")
	}
}

// A decision-only instance (no broker configured) reports that execution is not
// available rather than pretending to enforce.
func TestDecisionOnlyInstanceRefusesExecute(t *testing.T) {
	base := newEnv(t)
	srv, err := gateway.New(gateway.Options{
		Directory: base.dir, PDP: base.pdp,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	status, body := execute(t, ts, agentKey,
		`{"tool":"wallet","operation":"balance","parameters":{},"subject_id":"`+driverID+`"}`)
	if status != http.StatusNotImplemented {
		t.Fatalf("status = %d, want 501", status)
	}
	if errCode(body) != "execution_not_configured" {
		t.Errorf("error code = %q", errCode(body))
	}
}

// The EnforcingBroker itself refuses to issue for a non-permitting decision,
// independently of the HTTP layer. This is the unit-level guarantee the whole
// endpoint rests on.
func TestEnforcingBrokerRefusesNonPermitting(t *testing.T) {
	store := credentials.NewStaticStore()
	_ = store.Enroll(tenantTry, "wallet", walletSecret)
	broker := credentials.EnforcingBroker{Store: store}

	for _, v := range []decision.Verdict{decision.VerdictDeny, decision.VerdictRequireApproval} {
		d := decision.Decision{ID: "dec_1", Tenant: tenantTry, ToolName: "wallet", Operation: "withdraw", Verdict: v}
		if _, err := broker.Issue(context.Background(), d, time.Minute); err == nil {
			t.Errorf("broker issued a capability for a %s decision", v)
		}
	}
}

// An enrolled, permitted decision brokers the real secret and binds it to the
// decision.
func TestEnforcingBrokerIssuesBoundCredential(t *testing.T) {
	store := credentials.NewStaticStore()
	_ = store.Enroll(tenantTry, "wallet", walletSecret)
	broker := credentials.EnforcingBroker{Store: store}

	d := decision.Decision{
		ID: "dec_1", Tenant: tenantTry, ToolName: "wallet", Operation: "withdraw",
		Verdict: decision.VerdictAllow, DecidedAt: time.Now(),
	}
	cap, err := broker.Issue(context.Background(), d, time.Minute)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if !cap.Brokered {
		t.Error("an enforced capability does not report as brokered")
	}
	if cap.Token != walletSecret {
		t.Errorf("capability token = %q, want the enrolled secret", cap.Token)
	}
	if !cap.Valid("dec_1", time.Now()) {
		t.Error("the capability is not valid for its decision")
	}
	if cap.Valid("dec_other", time.Now()) {
		t.Error("the capability validated against a different decision")
	}
}

// The brokered secret must never appear in the execute response body.
func TestBrokeredSecretNeverReturnedToCaller(t *testing.T) {
	e := newEnforcingEnv(t)

	ac := e.contract(t, agentKey, driverID, "withdraw", `{"amount_minor":24000000}`)
	e.approvals.Approve(tenantTry, ac.ParametersHash)

	req, _ := http.NewRequest(http.MethodPost, e.server.URL+"/v1/execute", strings.NewReader(
		`{"tool":"wallet","operation":"withdraw","parameters":{"amount_minor":24000000},"subject_id":"`+driverID+`"}`))
	req.Header.Set("Authorization", "Bearer "+agentKey)
	resp, err := e.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(raw), walletSecret) {
		t.Error("the brokered secret leaked into the execute response")
	}
}
