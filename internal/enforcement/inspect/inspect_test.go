package inspect

import (
	"regexp"
	"strings"
	"testing"

	"github.com/chrisokeke147/runtimex/internal/core/actioncontract"
)

// Fake credentials, assembled at runtime so that secret scanners (GitHub push
// protection, gitleaks) do not mistake the test source for a leaked key. The
// detector sees exactly the same strings.
var (
	fakeStripeKey  = "sk_" + "live_4eC39HqLyjWDarjtT1zdp7dc"
	fakeSlackToken = "xox" + "b-1234567890-abcdefghijklmnop"
)

func params(t *testing.T, raw string) actioncontract.Parameters {
	t.Helper()
	p, err := actioncontract.ParametersFromJSON([]byte(raw))
	if err != nil {
		t.Fatalf("params: %v", err)
	}
	return p
}

func classesOf(t *testing.T, raw string) []string {
	t.Helper()
	return New().Classifications(params(t, raw))
}

func has(classes []string, want string) bool {
	for _, c := range classes {
		if c == want {
			return true
		}
	}
	return false
}

// Each shipped detector must fire on a representative secret. These are the
// controls the policy rules depend on, so a regression here silently disarms
// them.
func TestDetectsSecrets(t *testing.T) {
	cases := map[string]struct {
		value string
		want  string
	}{
		"aws access key":  {"AKIAIOSFODNN7EXAMPLE", ClassCloudKey},
		"google api key":  {"AIza01234567890123456789012345678901234", ClassCloudKey},
		"stripe live key": {fakeStripeKey, ClassAPIKey},
		"slack token":     {fakeSlackToken, ClassAPIKey},
		"github pat":      {"ghp_1234567890abcdefghijklmnopqrstuvwxyzA", ClassToken},
		"runtimex key":    {"rtx_live_abcdefghijklmnopqrstuvwx", ClassCredential},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			got := classesOf(t, `{"field":"`+c.value+`"}`)
			if !has(got, c.want) {
				t.Errorf("value %q classified as %v, want %s", c.value, got, c.want)
			}
		})
	}
}

func TestDetectsJWT(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1Ni000000.eyJzdWIiOiIxMjM0NTY3ODkwIn0000000.SflKxwRJSMeKKF2QT4fwpMe000000"
	if got := classesOf(t, `{"auth":"Bearer `+jwt+`"}`); !has(got, ClassToken) {
		t.Errorf("JWT not classified as a token: %v", got)
	}
}

func TestDetectsPrivateKey(t *testing.T) {
	pem := "-----BEGIN RSA PRIVATE KEY-----\\nMIIEpAIBAAKCAQEA...\\n-----END RSA PRIVATE KEY-----"
	if got := classesOf(t, `{"key":"`+pem+`"}`); !has(got, ClassPrivateKey) {
		t.Errorf("PEM private key not classified: %v", got)
	}
}

// Card detection must be precise: a Luhn-valid number is flagged, an invalid
// run of the same length is not. Over-flagging order ids as cards is how the
// control gets disabled.
func TestCardDetectionUsesLuhn(t *testing.T) {
	valid := []string{
		"4242424242424242",    // Visa test
		"4242 4242 4242 4242", // with spaces
		"4000-0000-0000-0002", // with hyphens
		"5555555555554444",    // Mastercard test
	}
	for _, v := range valid {
		if got := classesOf(t, `{"pan":"`+v+`"}`); !has(got, ClassCard) {
			t.Errorf("valid card %q not detected: %v", v, got)
		}
	}

	invalid := []string{
		"4242424242424241", // one digit off: fails Luhn
		"1234567890123456", // sequential, fails Luhn
		"0000000000000001", // fails Luhn
	}
	for _, v := range invalid {
		if got := classesOf(t, `{"ref":"`+v+`"}`); has(got, ClassCard) {
			t.Errorf("non-card %q was flagged as a card: %v", v, got)
		}
	}
}

func TestDetectsEmail(t *testing.T) {
	if got := classesOf(t, `{"to":"driver@example.com"}`); !has(got, ClassEmail) {
		t.Errorf("email not detected: %v", got)
	}
}

// The false-positive corpus: ordinary parameters must classify as nothing.
// Over-defence is the dominant failure mode of detection controls, so this is
// as important as detection itself.
func TestBenignParametersAreNotFlagged(t *testing.T) {
	benign := []string{
		`{"amount_minor":24000000,"currency":"NGN"}`,
		`{"account_number":"0123456789"}`,
		`{"reference":"txn-8837-aa","note":"monthly payout"}`,
		`{"order_id":"ORD-2026-000123","qty":3}`,
		`{"message":"please transfer the funds to my account"}`,
		`{"description":"AKIA is a common prefix but this is not a key"}`,
		`{"id":"550e8400-e29b-41d4-a716-446655440000"}`,
		`{"phone":"+2348012345678"}`,
		`{"ratio":1.5,"enabled":true,"tags":["a","b"]}`,
	}
	for _, b := range benign {
		if got := New().Classifications(params(t, b)); len(got) != 0 {
			t.Errorf("benign params %s were classified as %v", b, got)
		}
	}
}

// The detector must find secrets at any depth, or a payload can hide one by
// nesting it.
func TestWalksNestedStructures(t *testing.T) {
	raw := `{"outer":{"inner":{"key":"` + fakeStripeKey + `"}},"list":["ok","ghp_1234567890abcdefghijklmnopqrstuvwxyzA"]}`
	got := New().Inspect(params(t, raw))
	if len(got) < 2 {
		t.Fatalf("expected findings in nested object and array, got %v", got)
	}
	var foundNested, foundArray bool
	for _, f := range got {
		if strings.HasPrefix(f.Path, "params.outer.inner") {
			foundNested = true
		}
		if strings.HasPrefix(f.Path, "params.list[") {
			foundArray = true
		}
	}
	if !foundNested || !foundArray {
		t.Errorf("did not classify at all depths: %v", got)
	}
}

// A finding reports the path, never the value. Evidence and logs depend on this.
func TestFindingsNeverContainTheValue(t *testing.T) {
	secret := fakeStripeKey
	findings := New().Inspect(params(t, `{"stripe":"`+secret+`"}`))
	if len(findings) == 0 {
		t.Fatal("expected a finding")
	}
	for _, f := range findings {
		if strings.Contains(f.Class, secret) || strings.Contains(f.Path, secret) {
			t.Errorf("a finding leaked the secret value: %+v", f)
		}
	}
}

// Deployment-specific patterns (e.g. a national ID) are added as configuration,
// not baked into the engine.
func TestCustomPatterns(t *testing.T) {
	// A fictional national-ID format, supplied by a deployment rather than the
	// engine, which stays jurisdiction-neutral.
	d := New(WithPattern("pii.national_id", regexp.MustCompile(`\bID-\d{9}\b`)))
	got := d.Classifications(params(t, `{"citizen":"ID-123456789"}`))
	if !has(got, "pii.national_id") {
		t.Errorf("custom pattern did not fire: %v", got)
	}
	// The built-in detector must not know this format.
	if base := classesOf(t, `{"citizen":"ID-123456789"}`); has(base, "pii.national_id") {
		t.Errorf("the engine hardcoded a jurisdiction-specific pattern: %v", base)
	}
}

// Classifications are sorted and deduplicated: the same secret in two fields
// yields one classification, and the order is stable for reproducible evidence.
func TestClassificationsAreSortedAndDeduped(t *testing.T) {
	raw := `{"a":"` + fakeStripeKey + `","b":"` + fakeStripeKey + `","c":"driver@example.com"}`
	got := New().Classifications(params(t, raw))
	if len(got) != 2 {
		t.Fatalf("expected 2 distinct classes, got %v", got)
	}
	if got[0] > got[1] {
		t.Errorf("classifications not sorted: %v", got)
	}
}

func BenchmarkInspect(b *testing.B) {
	p, err := actioncontract.ParametersFromJSON([]byte(
		`{"amount_minor":24000000,"account_number":"0123456789","note":"monthly payout","currency":"NGN"}`))
	if err != nil {
		b.Fatal(err)
	}
	d := New()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = d.Classifications(p)
	}
}

func TestMintedRuntimeXKeysAreDetected(t *testing.T) {
	d := New()
	for _, k := range []string{
		"rtx_dp_" + strings.Repeat("a1", 32),
		"rtx_cp_" + strings.Repeat("0f", 32),
	} {
		if got := d.ScanText("leaked: " + k); !contains(got, ClassCredential) {
			t.Errorf("%s...: classes %v, want %s", k[:10], got, ClassCredential)
		}
	}
}

func TestScanTextFindsClassesInFreeText(t *testing.T) {
	d := New()
	body := `{"account":"x","note":"contact ops@example.com","key":"AKIAIOSFODNN7EXAMPLE"} card 4111 1111 1111 1111`
	got := d.ScanText(body)
	for _, want := range []string{ClassCloudKey, ClassEmail, ClassCard} {
		if !contains(got, want) {
			t.Errorf("missing %s in %v", want, got)
		}
	}
	if len(d.ScanText(`{"balance":1200,"currency":"NGN"}`)) != 0 {
		t.Error("clean text produced classifications")
	}
	for _, c := range got {
		if strings.Contains(c, "AKIA") || strings.Contains(c, "4111") {
			t.Fatalf("a classification leaked matched content: %q", c)
		}
	}
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
