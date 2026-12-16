package actioncontract

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/core/tool"
)

const testNonce = "n0nce-0123456789abcdef"

var testRequestedAt = time.Date(2026, 8, 18, 12, 0, 0, 0, time.UTC)

func testPrincipal() principal.Principal {
	return principal.Principal{
		Tenant: "ten_try",
		Agent: principal.Agent{
			ID:      "agt_try_wallet",
			Name:    "try-wallet-agent",
			Version: "1.4.2",
		},
		Subject: &principal.Subject{
			ID:   "usr_083",
			Type: "user",
			Role: "driver",
		},
		Session:         "ses_abc",
		AssertionSource: principal.AssertionSourceRuntimeXVerified,
	}
}

func newTestContract(t *testing.T) ActionContract {
	t.Helper()
	ac, err := New(
		"act_1",
		testPrincipal(),
		tool.ID("tl_wallet"),
		"wallet",
		"withdraw",
		Resource{Type: "wallet", ID: "wallet-083"},
		mustParams(t, `{"amount_minor":240000000,"currency":"NGN"}`),
		testRequestedAt,
		5*time.Minute,
		testNonce,
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return ac
}

func TestNewBindsParameterHash(t *testing.T) {
	ac := newTestContract(t)
	if ac.ParametersHash == "" {
		t.Fatal("New did not bind a parameter hash")
	}
	want := mustHash(t, ac.Parameters)
	if ac.ParametersHash != want {
		t.Errorf("bound hash %s, want %s", ac.ParametersHash, want)
	}
	if err := ac.VerifyParametersHash(); err != nil {
		t.Errorf("VerifyParametersHash on a fresh contract: %v", err)
	}
}

func TestQualified(t *testing.T) {
	if got := newTestContract(t).Qualified(); got != "wallet.withdraw" {
		t.Errorf("Qualified() = %q, want wallet.withdraw", got)
	}
}

// Swapping parameters after authorization must be detected. This is the control
// that stops approval for a small transfer being reused for a large one.
func TestParameterSubstitutionIsDetected(t *testing.T) {
	ac := newTestContract(t)
	ac.Parameters = mustParams(t, `{"amount_minor":999999999999,"currency":"NGN"}`)

	if err := ac.VerifyParametersHash(); err == nil {
		t.Fatal("substituted parameters passed hash verification")
	}
	if err := ac.Validate(); err == nil {
		t.Fatal("Validate accepted a contract whose parameters no longer match its hash")
	}
}

func TestValidateRejectsMissingFields(t *testing.T) {
	cases := map[string]func(*ActionContract){
		"empty id":          func(a *ActionContract) { a.ID = "" },
		"empty tool id":     func(a *ActionContract) { a.Tool = "" },
		"empty tool name":   func(a *ActionContract) { a.ToolName = "" },
		"empty operation":   func(a *ActionContract) { a.Operation = "" },
		"empty hash":        func(a *ActionContract) { a.ParametersHash = "" },
		"zero requested_at": func(a *ActionContract) { a.RequestedAt = time.Time{} },
		"zero expires_at":   func(a *ActionContract) { a.ExpiresAt = time.Time{} },
		"no agent version":  func(a *ActionContract) { a.Principal.Agent.Version = "" },
		"no tenant":         func(a *ActionContract) { a.Tenant = ""; a.Principal.Tenant = "" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			ac := newTestContract(t)
			mutate(&ac)
			if err := ac.Validate(); err == nil {
				t.Errorf("Validate accepted a contract with %s", name)
			}
		})
	}
}

// A contract naming one tenant while its principal names another describes two
// tenants at once and must never reach a policy.
func TestValidateRejectsTenantMismatch(t *testing.T) {
	ac := newTestContract(t)
	ac.Tenant = "ten_other"
	err := ac.Validate()
	if err == nil {
		t.Fatal("Validate accepted a tenant mismatch")
	}
	if !strings.Contains(err.Error(), "does not match principal tenant") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestValidateRejectsShortNonce(t *testing.T) {
	ac := newTestContract(t)
	ac.Nonce = "short"
	if err := ac.Validate(); err == nil {
		t.Error("Validate accepted a nonce below the minimum length")
	}
}

func TestNewRejectsShortNonce(t *testing.T) {
	_, err := New("act_1", testPrincipal(), "tl_wallet", "wallet", "withdraw",
		Resource{}, mustParams(t, `{}`), testRequestedAt, time.Minute, "tooshort")
	if err == nil {
		t.Error("New accepted a nonce below the minimum length")
	}
}

// An unbounded TTL is an unbounded replay window.
func TestValidateRejectsExcessiveTTL(t *testing.T) {
	_, err := New("act_1", testPrincipal(), "tl_wallet", "wallet", "withdraw",
		Resource{}, mustParams(t, `{}`), testRequestedAt, MaxTTL+time.Second, testNonce)
	if err == nil {
		t.Errorf("New accepted a TTL beyond the %s maximum", MaxTTL)
	}
}

func TestValidateAcceptsMaximumTTL(t *testing.T) {
	if _, err := New("act_1", testPrincipal(), "tl_wallet", "wallet", "withdraw",
		Resource{}, mustParams(t, `{}`), testRequestedAt, MaxTTL, testNonce); err != nil {
		t.Errorf("New rejected exactly the maximum TTL: %v", err)
	}
}

func TestValidateRejectsExpiryBeforeRequest(t *testing.T) {
	ac := newTestContract(t)
	ac.ExpiresAt = ac.RequestedAt.Add(-time.Second)
	if err := ac.Validate(); err == nil {
		t.Error("Validate accepted expires_at before requested_at")
	}
}

func TestExpiry(t *testing.T) {
	ac := newTestContract(t)
	cases := []struct {
		name    string
		now     time.Time
		expired bool
	}{
		{"before expiry", ac.ExpiresAt.Add(-time.Second), false},
		{"exactly at expiry", ac.ExpiresAt, true},
		{"after expiry", ac.ExpiresAt.Add(time.Second), true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ac.IsExpired(c.now); got != c.expired {
				t.Errorf("IsExpired(%s) = %v, want %v", c.name, got, c.expired)
			}
			err := ac.CheckFresh(c.now)
			if c.expired && !errors.Is(err, ErrExpired) {
				t.Errorf("CheckFresh(%s) = %v, want ErrExpired", c.name, err)
			}
			if !c.expired && err != nil {
				t.Errorf("CheckFresh(%s) = %v, want nil", c.name, err)
			}
		})
	}
}

// A contract that has expired is still structurally valid; only its freshness
// changed. Conflating the two would make Validate time-dependent and therefore
// untestable.
func TestValidateIsIndependentOfExpiry(t *testing.T) {
	ac := newTestContract(t)
	if err := ac.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if err := ac.CheckFresh(ac.ExpiresAt.Add(time.Hour)); err == nil {
		t.Fatal("expected the contract to be stale")
	}
	if err := ac.Validate(); err != nil {
		t.Errorf("Validate became sensitive to expiry: %v", err)
	}
}

func TestUntrustedContentIsDerivedNotAsserted(t *testing.T) {
	cases := []struct {
		name       string
		provenance []Source
		want       bool
	}{
		{"no sources", nil, false},
		{"all trusted", []Source{
			{Kind: "user_message", Untrusted: false},
			{Kind: "internal_db", Untrusted: false},
		}, false},
		{"one untrusted", []Source{
			{Kind: "user_message", Untrusted: false},
			{Kind: "web", URI: "https://example.test/page", Untrusted: true},
		}, true},
		{"all untrusted", []Source{
			{Kind: "email", Untrusted: true},
			{Kind: "rag", Untrusted: true},
		}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := Context{Provenance: c.provenance}
			if got := ctx.HasUntrustedContent(); got != c.want {
				t.Errorf("HasUntrustedContent() = %v, want %v", got, c.want)
			}
			var wantN int
			for _, s := range c.provenance {
				if s.Untrusted {
					wantN++
				}
			}
			if got := len(ctx.UntrustedSources()); got != wantN {
				t.Errorf("UntrustedSources() returned %d, want %d", got, wantN)
			}
		})
	}
}

func TestValidateRejectsProvenanceWithoutKind(t *testing.T) {
	ac := newTestContract(t)
	ac.Context.Provenance = []Source{{URI: "https://example.test", Untrusted: true}}
	if err := ac.Validate(); err == nil {
		t.Error("Validate accepted a provenance entry with no kind")
	}
}

func TestResourceString(t *testing.T) {
	cases := []struct {
		res  Resource
		want string
	}{
		{Resource{Type: "wallet", ID: "wallet-083"}, "wallet:wallet-083"},
		{Resource{}, ""},
	}
	for _, c := range cases {
		if got := c.res.String(); got != c.want {
			t.Errorf("Resource%+v.String() = %q, want %q", c.res, got, c.want)
		}
	}
	if !(Resource{}).IsZero() {
		t.Error("empty Resource should be zero")
	}
	if (Resource{Type: "wallet"}).IsZero() {
		t.Error("Resource with a type should not be zero")
	}
}

// New normalizes timestamps to UTC so that evidence is comparable across
// deployments in different zones.
func TestNewNormalizesToUTC(t *testing.T) {
	zone := time.FixedZone("WAT", 1*60*60)
	local := testRequestedAt.In(zone)
	ac, err := New("act_1", testPrincipal(), "tl_wallet", "wallet", "withdraw",
		Resource{}, mustParams(t, `{}`), local, time.Minute, testNonce)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if ac.RequestedAt.Location() != time.UTC || ac.ExpiresAt.Location() != time.UTC {
		t.Errorf("timestamps not normalized to UTC: requested=%v expires=%v",
			ac.RequestedAt.Location(), ac.ExpiresAt.Location())
	}
	if !ac.RequestedAt.Equal(testRequestedAt) {
		t.Errorf("normalization changed the instant: got %v want %v", ac.RequestedAt, testRequestedAt)
	}
}

func BenchmarkContractValidate(b *testing.B) {
	p, err := ParametersFromJSON([]byte(`{"amount_minor":240000000,"currency":"NGN"}`))
	if err != nil {
		b.Fatal(err)
	}
	ac, err := New("act_1", testPrincipal(), "tl_wallet", "wallet", "withdraw",
		Resource{Type: "wallet", ID: "wallet-083"}, p, testRequestedAt, 5*time.Minute, testNonce)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := ac.Validate(); err != nil {
			b.Fatal(err)
		}
	}
}
