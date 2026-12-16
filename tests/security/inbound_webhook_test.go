package security_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/chrisokeke147/runtimex/internal/adapters/whatsapp"
	"github.com/chrisokeke147/runtimex/internal/core/decision"
	"github.com/chrisokeke147/runtimex/internal/enforcement/approvals"
	"github.com/chrisokeke147/runtimex/internal/enforcement/gateway"
)

// inboundEnv wires the gateway with the approvals Manager and the WhatsApp
// channel registered for inbound webhooks.
type inboundEnv struct {
	*env
	server    *httptest.Server
	transport *capturingTransport
	channel   *whatsapp.Channel
	manager   *approvals.Manager
}

func newInboundEnv(t *testing.T) *inboundEnv {
	t.Helper()
	base := newEnv(t)

	transport := &capturingTransport{}
	channel := whatsapp.New(transport, fixedNumbers{})
	mgr, err := approvals.New(approvals.Options{Recorder: base.approvals})
	if err != nil {
		t.Fatalf("approvals.New: %v", err)
	}
	mgr.Register(channel)

	srv, err := gateway.New(gateway.Options{
		Directory: base.dir,
		PDP:       base.pdp,
		Approvals: mgr,
		Inbound:   map[string]gateway.InboundChannel{whatsapp.ChannelName: channel},
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	return &inboundEnv{env: base, server: ts, transport: transport, channel: channel, manager: mgr}
}

func postForm(t *testing.T, ts *httptest.Server, path string, form url.Values) (int, string) {
	t.Helper()
	resp, err := ts.Client().PostForm(ts.URL+path, form)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

var inboundCodeRe = regexp.MustCompile(`code (\d{6})`)

// The full loop through HTTP: REQUIRE_APPROVAL, an OTP delivered, and the
// subject's WhatsApp reply arriving as a provider webhook records the approval,
// so a re-evaluation returns ALLOW.
func TestInboundWebhookCompletesApproval(t *testing.T) {
	e := newInboundEnv(t)
	const params = `{"amount_minor":24000000,"currency":"NGN"}`

	// 1. The withdrawal requires approval; open it so the OTP is delivered.
	ac := e.contract(t, agentKey, driverID, "withdraw", params)
	first := e.decide(t, ac)
	if first.Decision.Verdict != decision.VerdictRequireApproval {
		t.Fatalf("verdict = %s, want REQUIRE_APPROVAL", first.Decision.Verdict)
	}
	if _, err := e.manager.Open(context.Background(), first.Decision, "Withdraw from your wallet"); err != nil {
		t.Fatalf("Open: %v", err)
	}
	m := inboundCodeRe.FindStringSubmatch(e.transport.lastBody())
	if m == nil {
		t.Fatalf("no OTP delivered: %q", e.transport.lastBody())
	}
	code := m[1]

	// 2. A wrong code arrives via the webhook: 200, but nothing recorded.
	status, body := postForm(t, e.server, "/v1/channels/whatsapp/inbound", url.Values{
		"From": {"whatsapp:+2348010000000"}, "Body": {"000000"},
	})
	if status != http.StatusOK {
		t.Fatalf("wrong-code webhook status = %d", status)
	}
	if !strings.Contains(body, "not_authorized") {
		t.Errorf("wrong code response = %s", body)
	}
	if e.approvals.Granted(ac.Tenant, ac.ParametersHash) {
		t.Fatal("a wrong code recorded an approval via the webhook")
	}

	// 3. The correct code arrives; the approval is recorded.
	status, body = postForm(t, e.server, "/v1/channels/whatsapp/inbound", url.Values{
		"From": {"whatsapp:+2348010000000"}, "Body": {"Approve " + code},
	})
	if status != http.StatusOK || !strings.Contains(body, "approved") {
		t.Fatalf("correct-code webhook: status=%d body=%s", status, body)
	}
	if !e.approvals.Granted(ac.Tenant, ac.ParametersHash) {
		t.Fatal("the correct code did not record an approval")
	}

	// 4. Re-evaluation now permits the action.
	second := e.decide(t, e.contract(t, agentKey, driverID, "withdraw", params))
	if second.Decision.Verdict != decision.VerdictAllowWithObligations {
		t.Fatalf("after approval, verdict = %s, want ALLOW_WITH_OBLIGATIONS", second.Decision.Verdict)
	}
}

// An inbound message from a number with no pending request is a harmless no-op.
func TestInboundWebhookNoPendingRequest(t *testing.T) {
	e := newInboundEnv(t)
	status, body := postForm(t, e.server, "/v1/channels/whatsapp/inbound", url.Values{
		"From": {"whatsapp:+2340000000000"}, "Body": {"123456"},
	})
	if status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}
	if !strings.Contains(body, "no_pending_request") {
		t.Errorf("body = %s", body)
	}
}

// An unknown channel path is a 404.
func TestInboundWebhookUnknownChannel(t *testing.T) {
	e := newInboundEnv(t)
	status, _ := postForm(t, e.server, "/v1/channels/telegram/inbound", url.Values{"From": {"x"}})
	if status != http.StatusNotFound {
		t.Errorf("status = %d, want 404", status)
	}
}

// A gateway with no approval channels configured reports the endpoint is not
// available rather than silently accepting.
func TestInboundWebhookNotConfigured(t *testing.T) {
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

	status, _ := postForm(t, ts, "/v1/channels/whatsapp/inbound", url.Values{"From": {"x"}})
	if status != http.StatusNotImplemented {
		t.Errorf("status = %d, want 501", status)
	}
}

// When a validator is configured, an unauthenticated webhook is refused before
// any lookup.
func TestInboundWebhookSignatureValidation(t *testing.T) {
	base := newEnv(t)
	transport := &capturingTransport{}
	channel := whatsapp.New(transport, fixedNumbers{})
	mgr, _ := approvals.New(approvals.Options{Recorder: base.approvals})
	mgr.Register(channel)

	srv, err := gateway.New(gateway.Options{
		Directory: base.dir, PDP: base.pdp,
		Approvals: mgr,
		Inbound:   map[string]gateway.InboundChannel{whatsapp.ChannelName: channel},
		InboundValidator: func(r *http.Request) bool {
			return r.Header.Get("X-Signature") == "valid"
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	// No signature -> rejected.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/channels/whatsapp/inbound",
		strings.NewReader("From=x&Body=1"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("unsigned webhook status = %d, want 403", resp.StatusCode)
	}
}
