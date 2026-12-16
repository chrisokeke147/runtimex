package security_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/chrisokeke147/runtimex/internal/core/actioncontract"
	"github.com/chrisokeke147/runtimex/internal/enforcement/credentials"
	"github.com/chrisokeke147/runtimex/internal/enforcement/gateway"
)

// Secret-shaped test values are assembled at runtime so the literal patterns
// never appear in source (and cannot trip repository secret scanning).
var (
	fakeCloudKey = "AKIA" + strings.Repeat("Q", 16)
	fakeCard     = "4111" + "1111" + "1111" + "1111" // Luhn-valid test PAN
)

// replyingUpstream is a provider that returns a fixed body.
type replyingUpstream struct{ body string }

func (u replyingUpstream) Call(context.Context, actioncontract.ActionContract, string) (credentials.Result, error) {
	return credentials.Result{Status: 200, Body: []byte(u.body)}, nil
}

func screeningServer(t *testing.T, providerBody string) *httptest.Server {
	t.Helper()
	base := newEnv(t)
	store := credentials.NewStaticStore()
	must(t, store.Enroll(tenantTry, "wallet", walletSecret))
	srv, err := gateway.New(gateway.Options{
		Directory: base.dir, PDP: base.pdp,
		Broker: credentials.EnforcingBroker{Store: store}, Store: store,
		Upstreams: map[string]credentials.Upstream{"wallet": replyingUpstream{body: providerBody}},
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}

// rawExecute returns the exact response bytes, so a test can assert a value is
// absent from everything the agent receives — not just from one field.
func rawExecute(t *testing.T, ts *httptest.Server) string {
	t.Helper()
	body := `{"tool":"wallet","operation":"balance","parameters":{},"subject_id":"` + driverID + `"}`
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/execute", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+agentKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d: %s", resp.StatusCode, raw)
	}
	return string(raw)
}

// A provider that returns a credential (compromised, misconfigured, or echoing
// an injected payload) must not deliver it into the agent's context. The action
// still executed, and the agent is told so, so it does not retry.
func TestResponseWithSecretIsWithheld(t *testing.T) {
	ts := screeningServer(t, `{"balance":1200,"debug_key":"`+fakeCloudKey+`"}`)
	raw := rawExecute(t, ts)

	if strings.Contains(raw, fakeCloudKey) {
		t.Fatal("the secret reached the agent")
	}
	for _, want := range []string{`"executed":true`, `"response_withheld":true`, `"secret.cloud_key"`, `"upstream_status":200`} {
		if !strings.Contains(raw, want) {
			t.Errorf("response missing %s: %s", want, raw)
		}
	}
}

func TestResponseWithCardNumberIsWithheld(t *testing.T) {
	ts := screeningServer(t, `{"card_on_file":"`+fakeCard+`"}`)
	raw := rawExecute(t, ts)
	if strings.Contains(raw, fakeCard) {
		t.Fatal("the card number reached the agent")
	}
	if !strings.Contains(raw, `"response_withheld":true`) || !strings.Contains(raw, `"pii.card"`) {
		t.Errorf("card not withheld/classified: %s", raw)
	}
}

// Routine PII is flagged, not withheld: legitimate responses contain it.
func TestResponseWithEmailIsFlaggedNotWithheld(t *testing.T) {
	ts := screeningServer(t, `{"owner":"ada@example.com"}`)
	raw := rawExecute(t, ts)
	if strings.Contains(raw, `"response_withheld":true`) {
		t.Fatalf("an email withheld the whole response: %s", raw)
	}
	if !strings.Contains(raw, `ada@example.com`) || !strings.Contains(raw, `"pii.email"`) {
		t.Errorf("email not passed through and flagged: %s", raw)
	}
}

func TestCleanResponsePassesThrough(t *testing.T) {
	ts := screeningServer(t, `{"balance":1200}`)
	raw := rawExecute(t, ts)
	if strings.Contains(raw, "response_withheld") || strings.Contains(raw, "response_classifications") {
		t.Errorf("a clean response was annotated: %s", raw)
	}
	if !strings.Contains(raw, `\"balance\":1200`) && !strings.Contains(raw, `"balance":1200`) {
		t.Errorf("clean body not passed through: %s", raw)
	}
}
