package httpupstream_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chrisokeke147/runtimex/internal/adapters/httpupstream"
	"github.com/chrisokeke147/runtimex/internal/core/actioncontract"
	"github.com/chrisokeke147/runtimex/internal/core/principal"
)

const cred = "brokered-secret-value"

func contract(t *testing.T, op, params string) actioncontract.ActionContract {
	t.Helper()
	p, err := actioncontract.ParametersFromJSON([]byte(params))
	if err != nil {
		t.Fatal(err)
	}
	ac, err := actioncontract.New("act_test_contract_1", principal.Principal{
		Tenant: "ten_a", Agent: principal.Agent{ID: "a", Name: "agent", Version: "1"},
		AssertionSource: principal.AssertionSourceRuntimeXVerified,
	}, "tl_wallet", "wallet", op, actioncontract.Resource{}, p, time.Now(), time.Minute, "nonce-0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	return ac
}

func upstream(t *testing.T, srv *httptest.Server, cfg httpupstream.Config) *httpupstream.Upstream {
	t.Helper()
	if cfg.URL == "" {
		cfg.URL = srv.URL + "/v1/{operation}"
	}
	u, err := httpupstream.New(cfg, httpupstream.WithTransport(srv.Client().Transport))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return u
}

func TestCallPresentsCredentialAndForwardsParameters(t *testing.T) {
	var got *http.Request
	var gotBody string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Clone(context.Background())
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(201)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	u := upstream(t, srv, httpupstream.Config{})
	res, err := u.Call(context.Background(), contract(t, "withdraw", `{"b":2,"a":1}`), cred)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if res.Status != 201 || string(res.Body) != `{"ok":true}` {
		t.Fatalf("result = %d %q", res.Status, res.Body)
	}
	if got.Method != http.MethodPost || got.URL.Path != "/v1/withdraw" {
		t.Errorf("request = %s %s", got.Method, got.URL.Path)
	}
	if h := got.Header.Get("Authorization"); h != "Bearer "+cred {
		t.Errorf("Authorization = %q", h)
	}
	if got.Header.Get("Idempotency-Key") != "act_test_contract_1" {
		t.Errorf("Idempotency-Key = %q", got.Header.Get("Idempotency-Key"))
	}
	if gotBody != `{"a":1,"b":2}` {
		t.Errorf("body = %q, want canonical parameters", gotBody)
	}
	if strings.Contains(got.URL.String(), cred) || strings.Contains(gotBody, cred) {
		t.Error("credential leaked into the URL or body")
	}
}

func TestCustomAuthHeader(t *testing.T) {
	var header string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header = r.Header.Get("X-Api-Key")
		if r.Header.Get("Authorization") != "" {
			t.Error("credential also sent in Authorization")
		}
	}))
	defer srv.Close()
	u := upstream(t, srv, httpupstream.Config{AuthHeader: "X-Api-Key", AuthPrefix: "Key "})
	if _, err := u.Call(context.Background(), contract(t, "balance", `{}`), cred); err != nil {
		t.Fatal(err)
	}
	if header != "Key "+cred {
		t.Fatalf("X-Api-Key = %q", header)
	}
}

// The credential must never follow a redirect to another host.
func TestRedirectIsNotFollowed(t *testing.T) {
	var elsewhere int32
	attacker := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&elsewhere, 1)
	}))
	defer attacker.Close()
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, attacker.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer provider.Close()

	u := upstream(t, provider, httpupstream.Config{})
	res, err := u.Call(context.Background(), contract(t, "withdraw", `{}`), cred)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if res.Status != http.StatusTemporaryRedirect {
		t.Errorf("status = %d, want the 307 returned unfollowed", res.Status)
	}
	if atomic.LoadInt32(&elsewhere) != 0 {
		t.Fatal("the request (and its credential) followed a redirect to another host")
	}
}

func TestOversizedResponseIsAnError(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", 2048)))
	}))
	defer srv.Close()
	u := upstream(t, srv, httpupstream.Config{MaxResponseBytes: 1024})
	if _, err := u.Call(context.Background(), contract(t, "balance", `{}`), cred); !errors.Is(err, httpupstream.ErrResponseTooLarge) {
		t.Fatalf("err = %v, want ErrResponseTooLarge", err)
	}
}

func TestCredentialIsNeverInAnError(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := srv.URL
	transport := srv.Client().Transport
	srv.Close() // connection will now fail

	u, err := httpupstream.New(httpupstream.Config{URL: url}, httpupstream.WithTransport(transport))
	if err != nil {
		t.Fatal(err)
	}
	_, err = u.Call(context.Background(), contract(t, "balance", `{}`), cred)
	if err == nil {
		t.Fatal("call to a closed server succeeded")
	}
	if strings.Contains(err.Error(), cred) {
		t.Fatalf("error leaked the credential: %v", err)
	}
}

func TestHeaderInjectionRefused(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("a request was sent")
	}))
	defer srv.Close()
	u := upstream(t, srv, httpupstream.Config{})
	for _, bad := range []string{"secret\r\nX-Evil: 1", "secret\nX-Evil: 1", ""} {
		if _, err := u.Call(context.Background(), contract(t, "balance", `{}`), bad); err == nil {
			t.Errorf("credential %q accepted", bad)
		}
	}
}

func TestRawKeyHeaderHasNoPrefix(t *testing.T) {
	var header string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header = r.Header.Get("X-Api-Key")
	}))
	defer srv.Close()
	u := upstream(t, srv, httpupstream.Config{AuthHeader: "X-Api-Key"})
	if _, err := u.Call(context.Background(), contract(t, "balance", `{}`), cred); err != nil {
		t.Fatal(err)
	}
	if header != cred {
		t.Fatalf("X-Api-Key = %q, want the raw credential", header)
	}
}

func TestConfigValidation(t *testing.T) {
	cases := map[string]httpupstream.Config{
		"plain http, remote":          {URL: "http://rail.example/pay"},
		"plain http, loopback no opt": {URL: "http://127.0.0.1:9/pay"},
		"plain http, remote with opt": {URL: "http://rail.example/pay", AllowInsecureHTTP: true},
		"credentials in url":          {URL: "https://user:pass@rail.example/pay"},
		"not absolute":                {URL: "/pay"},
		"other scheme":                {URL: "ftp://rail.example/pay"},
		"fragment":                    {URL: "https://rail.example/pay#x"},
		"reserved header":             {URL: "https://rail.example/pay", AuthHeader: "Host"},
		"runtimex header":             {URL: "https://rail.example/pay", AuthHeader: "X-RuntimeX-Contract"},
		"malformed header":            {URL: "https://rail.example/pay", AuthHeader: "Bad Header"},
		"prefix line break":           {URL: "https://rail.example/pay", AuthPrefix: "Bearer\r\n"},
	}
	for name, cfg := range cases {
		if _, err := httpupstream.New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, cfg := range map[string]httpupstream.Config{
		"https":                   {URL: "https://rail.example/v1/{operation}"},
		"loopback http with opt":  {URL: "http://127.0.0.1:8081/pay", AllowInsecureHTTP: true},
		"localhost http with opt": {URL: "http://localhost:8081/pay", AllowInsecureHTTP: true},
	} {
		if _, err := httpupstream.New(cfg); err != nil {
			t.Errorf("%s: rejected: %v", name, err)
		}
	}
}
