package security_test

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/chrisokeke147/runtimex/internal/enforcement/gateway"
)

// newGateway wires the real HTTP server over the real PDP.
func newGateway(t *testing.T, e *env) *httptest.Server {
	t.Helper()
	srv, err := gateway.New(gateway.Options{
		Directory: e.dir,
		PDP:       e.pdp,
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}

func post(t *testing.T, ts *httptest.Server, key, body string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/v1/decide", strings.NewReader(body))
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

func TestGatewayRequiresAuthentication(t *testing.T) {
	ts := newGateway(t, newEnv(t))
	body := `{"tool":"wallet","operation":"balance","parameters":{},"subject_id":"` + driverID + `"}`

	for name, key := range map[string]string{
		"no key":      "",
		"unknown key": "rtx_not_a_real_key_000000000000",
	} {
		t.Run(name, func(t *testing.T) {
			status, _ := post(t, ts, key, body)
			if status != http.StatusUnauthorized {
				t.Errorf("status = %d, want 401", status)
			}
		})
	}
}

// A control-plane key must not drive agent traffic. Separating the classes is
// what stops a leaked agent key from touching policy, and vice versa.
func TestGatewayRejectsWrongKeyClass(t *testing.T) {
	ts := newGateway(t, newEnv(t))
	status, body := post(t, ts, operatorKey,
		`{"tool":"wallet","operation":"balance","parameters":{},"subject_id":"`+driverID+`"}`)

	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", status)
	}
	if code := errCode(body); code != "wrong_key_class" {
		t.Errorf("error code = %q", code)
	}
}

// A denial is a successful evaluation, not a transport failure. A client must
// be able to distinguish "RuntimeX refused" from "RuntimeX was unreachable",
// because those call for opposite responses.
func TestGatewayReturns200ForDenials(t *testing.T) {
	ts := newGateway(t, newEnv(t))
	status, body := post(t, ts, agentKey,
		`{"tool":"wallet","operation":"withdraw","parameters":{"amount_minor":24000000},"subject_id":"`+riderID+`"}`)

	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if body["verdict"] != "DENY" {
		t.Errorf("verdict = %v, want DENY", body["verdict"])
	}
	if body["allowed"] != false {
		t.Errorf("allowed = %v, want false", body["allowed"])
	}
}

// The wire format has no tenant, agent, or role field. A body attempting to set
// one must be rejected outright rather than silently ignored: silent ignoring
// would let a caller believe it had escalated and leave no signal that it tried.
func TestGatewayRejectsIdentityAssertionsInBody(t *testing.T) {
	ts := newGateway(t, newEnv(t))

	for name, body := range map[string]string{
		"tenant": `{"tool":"wallet","operation":"balance","parameters":{},"tenant":"ten_other"}`,
		"role":   `{"tool":"wallet","operation":"balance","parameters":{},"role":"driver"}`,
		"agent":  `{"tool":"wallet","operation":"balance","parameters":{},"agent":"admin-agent"}`,
		"nonce":  `{"tool":"wallet","operation":"balance","parameters":{},"nonce":"aaaaaaaaaaaaaaaa"}`,
		"risk":   `{"tool":"wallet","operation":"balance","parameters":{},"risk_score":0}`,
	} {
		t.Run(name, func(t *testing.T) {
			status, resp := post(t, ts, agentKey, body)
			if status != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (body asserted %s)", status, name)
			}
			if code := errCode(resp); code != "invalid_request" {
				t.Errorf("error code = %q", code)
			}
		})
	}
}

// The role attached to a decision is the one RuntimeX looked up, never one the
// caller named. A rider id cannot become a driver by asking.
func TestGatewayRoleComesFromDirectory(t *testing.T) {
	ts := newGateway(t, newEnv(t))

	// The rider is denied a withdrawal.
	_, rider := post(t, ts, agentKey,
		`{"tool":"wallet","operation":"withdraw","parameters":{"amount_minor":1000},"subject_id":"`+riderID+`"}`)
	if rider["verdict"] != "DENY" {
		t.Errorf("rider verdict = %v, want DENY", rider["verdict"])
	}

	// The driver is gated, not denied.
	_, driver := post(t, ts, agentKey,
		`{"tool":"wallet","operation":"withdraw","parameters":{"amount_minor":1000},"subject_id":"`+driverID+`"}`)
	if driver["verdict"] != "REQUIRE_APPROVAL" {
		t.Errorf("driver verdict = %v, want REQUIRE_APPROVAL", driver["verdict"])
	}

	// A subject RuntimeX cannot vouch for is denied.
	_, unknown := post(t, ts, agentKey,
		`{"tool":"wallet","operation":"balance","parameters":{},"subject_id":"`+unknownID+`"}`)
	if unknown["verdict"] != "DENY" {
		t.Errorf("unknown subject verdict = %v, want DENY", unknown["verdict"])
	}
}

// Responses carry the parameter hash, never the values.
func TestGatewayResponseCarriesNoParameterValues(t *testing.T) {
	ts := newGateway(t, newEnv(t))
	const account = "5544332211"

	req, err := http.NewRequest(http.MethodPost, ts.URL+"/v1/decide", strings.NewReader(
		`{"tool":"wallet","operation":"withdraw","parameters":{"amount_minor":1000,"account_number":"`+
			account+`"},"subject_id":"`+driverID+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+agentKey)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)

	if strings.Contains(string(raw), account) {
		t.Error("the response echoed a parameter value")
	}
	if !strings.Contains(string(raw), "parameters_hash") {
		t.Error("the response carries no parameter hash")
	}
}

// Every decision made through HTTP lands in the evidence chain, and the
// response reports its position so a client can cite it.
func TestGatewayDecisionsAreRecorded(t *testing.T) {
	e := newEnv(t)
	ts := newGateway(t, e)

	_, body := post(t, ts, agentKey,
		`{"tool":"wallet","operation":"balance","parameters":{},"subject_id":"`+driverID+`"}`)

	if body["evidence_sequence"] == nil || body["evidence_hash"] == nil {
		t.Fatalf("response carries no evidence position: %v", body)
	}
	e.verifyChain()

	recs := e.records()
	if len(recs) != 1 {
		t.Fatalf("expected 1 record, got %d", len(recs))
	}
	if got, want := body["evidence_hash"], recs[0].Hash; got != want {
		t.Errorf("response hash %v does not match the stored record %v", got, want)
	}
}

func TestGatewayRejectsOversizedBody(t *testing.T) {
	ts := newGateway(t, newEnv(t))
	huge := strings.Repeat("a", gateway.MaxBodyBytes+1024)
	status, _ := post(t, ts, agentKey,
		`{"tool":"wallet","operation":"balance","parameters":{"blob":"`+huge+`"}}`)
	if status != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 for an oversized body", status)
	}
}

func TestGatewayHealth(t *testing.T) {
	ts := newGateway(t, newEnv(t))
	resp, err := ts.Client().Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
}

func errCode(body map[string]any) string {
	e, ok := body["error"].(map[string]any)
	if !ok {
		return ""
	}
	c, _ := e["code"].(string)
	return c
}
