package dashboard_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/actioncontract"
	"github.com/chrisokeke147/runtimex/internal/core/decision"
	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/enforcement/evidence"
	"github.com/chrisokeke147/runtimex/internal/enforcement/identity"
	"github.com/chrisokeke147/runtimex/internal/management/dashboard"
)

const (
	cpKeyA = "rtx_cp_tenant_a_000000000000000000"
	cpKeyB = "rtx_cp_tenant_b_000000000000000000"
	dpKeyA = "rtx_dp_tenant_a_000000000000000000"
)

func dec(tenant string, seq int, v decision.Verdict, reasons ...decision.ReasonCode) decision.Decision {
	p := principal.Principal{
		Tenant:          principal.TenantID(tenant),
		Agent:           principal.Agent{ID: "agt", Name: "wallet-agent", Version: "1"},
		Subject:         &principal.Subject{ID: "usr_1", Type: "user", Role: "rider"},
		AssertionSource: principal.AssertionSourceRuntimeXVerified,
	}
	d := decision.Decision{
		ID: "dec_" + tenant + string(rune('a'+seq)), Tenant: p.Tenant, Principal: p,
		Tool: "tl_wallet", ToolName: "wallet", Operation: "withdraw",
		Resource: actioncontract.Resource{Type: "wallet", ID: "w"}, ParametersHash: "h",
		Verdict: v, Risk: decision.NewRisk(60), DecidedAt: time.Date(2026, 9, 27, 10, 0, seq, 0, time.UTC),
		Nonce: "nonce-0123456789abcdef", Proof: decision.Proof{PolicyBundleDigest: "b", EngineVersion: "1"},
	}
	for _, r := range reasons {
		d.Reasons = append(d.Reasons, decision.Reason{Code: r, Policy: "p@1"})
	}
	if v == decision.VerdictRequireApproval {
		d.Obligations = []decision.Obligation{{Kind: decision.ObligationRequireApproval, Approval: &decision.ApprovalRequirement{
			Approvers: []string{"subject:self"}, Channel: "whatsapp", Timeout: time.Minute, OnTimeout: decision.OnTimeoutDeny}}}
	}
	return d
}

type fixture struct {
	srv      *httptest.Server
	evidence string
}

func setup(t *testing.T) fixture {
	t.Helper()
	path := filepath.Join(t.TempDir(), "evidence.log")
	w, err := evidence.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []decision.Decision{
		dec("ten_a", 1, decision.VerdictDeny, decision.ReasonPolicyMatch, decision.ReasonActionIrreversible),
		dec("ten_a", 2, decision.VerdictAllow),
		dec("ten_a", 3, decision.VerdictRequireApproval, decision.ReasonPolicyMatch),
		dec("ten_b", 1, decision.VerdictDeny, decision.ReasonPolicyMatch),
	} {
		if _, err := w.Append(d); err != nil {
			t.Fatal(err)
		}
	}
	_ = w.Close()

	dir := identity.NewDirectory()
	for raw, k := range map[string]identity.Key{
		cpKeyA: {Class: identity.KeyClassControlPlane, Tenant: "ten_a", AgentName: "op", AgentVersion: "1"},
		cpKeyB: {Class: identity.KeyClassControlPlane, Tenant: "ten_b", AgentName: "op", AgentVersion: "1"},
		dpKeyA: {Class: identity.KeyClassDataPlane, Tenant: "ten_a", AgentName: "wallet-agent", AgentVersion: "1"},
	} {
		if err := dir.AddKey(raw, k); err != nil {
			t.Fatal(err)
		}
	}
	s, err := dashboard.New(dashboard.Options{Directory: dir, EvidencePath: path})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return fixture{srv: srv, evidence: path}
}

func summary(t *testing.T, f fixture, key string) (int, dashboard.Summary) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, f.srv.URL+"/api/summary", nil)
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var s dashboard.Summary
	if resp.StatusCode == 200 {
		if err := json.NewDecoder(resp.Body).Decode(&s); err != nil {
			t.Fatal(err)
		}
	}
	return resp.StatusCode, s
}

func TestDashboardRequiresControlPlaneKey(t *testing.T) {
	f := setup(t)
	if code, _ := summary(t, f, ""); code != 401 {
		t.Errorf("no key: %d, want 401", code)
	}
	if code, _ := summary(t, f, "rtx_cp_unknown_00000000000000000000"); code != 401 {
		t.Errorf("unknown key: %d, want 401", code)
	}
	// An agent must not read the decisions made about it.
	if code, _ := summary(t, f, dpKeyA); code != 403 {
		t.Errorf("data-plane key: %d, want 403", code)
	}
}

func TestDashboardIsTenantScopedAndCountsCorrectly(t *testing.T) {
	f := setup(t)
	code, s := summary(t, f, cpKeyA)
	if code != 200 {
		t.Fatalf("status %d", code)
	}
	if s.Tenant != "ten_a" || s.Total != 3 {
		t.Fatalf("tenant %s total %d, want ten_a / 3 (another tenant's records leaked?)", s.Tenant, s.Total)
	}
	if s.Verdicts["DENY"] != 1 || s.Verdicts["ALLOW"] != 1 || s.Verdicts["REQUIRE_APPROVAL"] != 1 {
		t.Errorf("verdicts %v", s.Verdicts)
	}
	if s.ConsequentialBlocked != 1 {
		t.Errorf("consequential blocked = %d, want 1", s.ConsequentialBlocked)
	}
	if !s.Chain.OK || s.Chain.Records != 3 {
		t.Errorf("chain %+v", s.Chain)
	}
	if len(s.Recent) != 3 || s.Recent[0].Sequence != 3 {
		t.Errorf("recent not newest-first: %+v", s.Recent)
	}

	_, sb := summary(t, f, cpKeyB)
	if sb.Tenant != "ten_b" || sb.Total != 1 {
		t.Errorf("tenant b sees %d records", sb.Total)
	}
}

// A tampered record is reported, not silently displayed.
func TestDashboardReportsTampering(t *testing.T) {
	f := setup(t)
	raw, _ := os.ReadFile(f.evidence)
	tampered := strings.Replace(string(raw), `"verdict":"DENY"`, `"verdict":"ALLOW"`, 1)
	if err := os.WriteFile(f.evidence, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	_, s := summary(t, f, cpKeyA)
	if s.Chain.OK || !strings.Contains(s.Chain.Problem, "altered") {
		t.Fatalf("tampering not reported: %+v", s.Chain)
	}
}

func TestDashboardSecurityHeaders(t *testing.T) {
	f := setup(t)
	for _, path := range []string{"/", "/app.js", "/api/summary"} {
		resp, err := http.Get(f.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		csp := resp.Header.Get("Content-Security-Policy")
		if !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Errorf("%s: CSP %q", path, csp)
		}
		if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: nosniff missing", path)
		}
	}
}

// The page must never interpret evidence content as markup.
func TestDashboardScriptRendersTextOnly(t *testing.T) {
	f := setup(t)
	resp, err := http.Get(f.srv.URL + "/app.js")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	js, _ := io.ReadAll(resp.Body)
	for _, sink := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("} {
		if strings.Contains(string(js), sink) {
			t.Errorf("app.js uses %s", sink)
		}
	}
	page, _ := http.Get(f.srv.URL + "/")
	html, _ := io.ReadAll(page.Body)
	page.Body.Close()
	if strings.Contains(string(html), "<script>") || strings.Contains(string(html), "http://") || strings.Contains(string(html), "https://") {
		t.Error("index.html has inline script or an external resource")
	}
}
