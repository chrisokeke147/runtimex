package inspect

import (
	"bytes"
	"encoding/json"
	"regexp"
	"sort"
	"strings"

	"github.com/chrisokeke147/runtimex/internal/core/actioncontract"
)

// Classification strings. These are the values that reach policy conditions and
// risk scoring, so they are a stable contract: renaming one is a breaking change
// to any policy that references it. The prefix (`secret.` / `pii.`) is load
// bearing — the risk engine groups on it.
const (
	ClassCloudKey   = "secret.cloud_key"   // AWS/GCP-style access keys
	ClassAPIKey     = "secret.api_key"     // vendor API keys (Stripe, Slack, ...)
	ClassToken      = "secret.token"       // bearer tokens, JWTs
	ClassPrivateKey = "secret.private_key" // PEM private keys
	ClassCredential = "secret.credential"  // generic high-signal credential

	ClassCard  = "pii.card"  // payment card number (Luhn-valid)
	ClassEmail = "pii.email" // email address
)

// pattern is one named detector.
type pattern struct {
	class string
	re    *regexp.Regexp
}

// Go's regexp is RE2: no backtracking, so these are safe to run on
// attacker-controlled input without risking catastrophic blowup. Each pattern is
// deliberately narrow.
var builtinPatterns = []pattern{
	// Cloud access keys.
	{ClassCloudKey, regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA)[0-9A-Z]{16}\b`)}, // AWS
	{ClassCloudKey, regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`)},                             // Google API key

	// Vendor API keys with unambiguous prefixes.
	{ClassAPIKey, regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b`)}, // Stripe
	{ClassAPIKey, regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`)},             // Slack

	// Source-control tokens.
	{ClassToken, regexp.MustCompile(`\bgh[pousr]_[0-9A-Za-z]{36,}\b`)}, // GitHub
	// JWT: three base64url segments; the header segment starts with the encoding
	// of '{"' which is always "eyJ".
	{ClassToken, regexp.MustCompile(`\beyJ[0-9A-Za-z_\-]{10,}\.eyJ[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,}\b`)},

	// PEM private keys.
	{ClassPrivateKey, regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`)},

	// RuntimeX's own key format, so a leaked RuntimeX key is caught too.
	// rtx_dp_/rtx_cp_ are the keys `runtimex admin key create` mints.
	{ClassCredential, regexp.MustCompile(`\brtx_(?:dp|cp|live|test)_[0-9A-Za-z]{16,}\b`)},

	// Email.
	{ClassEmail, regexp.MustCompile(`\b[0-9A-Za-z._%+\-]+@[0-9A-Za-z.\-]+\.[A-Za-z]{2,}\b`)},
}

// digitRun finds sequences that could be payment card numbers. The Luhn check
// in the detector is what turns this from a noisy heuristic into a precise one.
var digitRun = regexp.MustCompile(`\b(?:\d[ -]?){13,19}\b`)

// Finding is one detected classification and where it occurred.
//
// It carries the parameter path, never the value. A caller that wants to redact
// uses the path; nothing here exposes what was matched.
type Finding struct {
	Class string
	Path  string
}

// Detector scans parameters for secrets and PII.
//
// The zero value is not usable; build one with New. A Detector is immutable
// after construction and safe for concurrent use.
type Detector struct {
	patterns  []pattern
	checkLuhn bool
}

// Option customises a Detector.
type Option func(*Detector)

// WithPattern adds a deployment-specific pattern, such as a national ID format.
// This is how jurisdiction-specific PII is added without baking it into the
// engine.
func WithPattern(class string, re *regexp.Regexp) Option {
	return func(d *Detector) {
		d.patterns = append(d.patterns, pattern{class: class, re: re})
	}
}

// New builds a Detector with the built-in patterns plus any options.
func New(opts ...Option) *Detector {
	d := &Detector{
		patterns:  append([]pattern(nil), builtinPatterns...),
		checkLuhn: true,
	}
	for _, o := range opts {
		o(d)
	}
	return d
}

// Inspect walks the parameters and returns the findings, ordered and
// deduplicated. It reads only string values: a secret is text, and numbers,
// booleans and nulls cannot carry one.
func (d *Detector) Inspect(p actioncontract.Parameters) []Finding {
	var findings []Finding
	seen := map[string]struct{}{}

	add := func(class, path string) {
		key := class + "\x00" + path
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		findings = append(findings, Finding{Class: class, Path: path})
	}

	var v any
	dec := json.NewDecoder(bytes.NewReader(p.Raw()))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil
	}
	d.walk("params", v, add)

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Path != findings[j].Path {
			return findings[i].Path < findings[j].Path
		}
		return findings[i].Class < findings[j].Class
	})
	return findings
}

// Classifications runs Inspect and returns just the distinct classification
// strings, which is what the ActionContract carries.
func (d *Detector) Classifications(p actioncontract.Parameters) []string {
	findings := d.Inspect(p)
	set := map[string]struct{}{}
	for _, f := range findings {
		set[f.Class] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for c := range set {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// ScanText returns the distinct classifications found anywhere in free text,
// such as a downstream response body that may or may not be JSON. Like the
// rest of the detector it reports classes only, never what matched.
func (d *Detector) ScanText(s string) []string {
	set := map[string]struct{}{}
	d.scan("", s, func(class, _ string) { set[class] = struct{}{} })
	out := make([]string, 0, len(set))
	for c := range set {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

func (d *Detector) walk(path string, v any, add func(class, path string)) {
	switch t := v.(type) {
	case string:
		d.scan(path, t, add)
	case map[string]any:
		for k, val := range t {
			d.walk(path+"."+k, val, add)
		}
	case []any:
		for i, e := range t {
			d.walk(path+"["+itoa(i)+"]", e, add)
		}
	}
}

func (d *Detector) scan(path, s string, add func(class, path string)) {
	for _, p := range d.patterns {
		if p.re.MatchString(s) {
			add(p.class, path)
		}
	}
	d.scanInjection(path, s, add)
	if d.checkLuhn {
		for _, cand := range digitRun.FindAllString(s, -1) {
			if luhnValid(stripSeparators(cand)) {
				add(ClassCard, path)
				break
			}
		}
	}
}

// luhnValid reports whether a digit string passes the Luhn checksum. This is
// what makes card detection precise: a random 16-digit run almost never passes,
// so a match is very likely a real card number rather than an order id.
func luhnValid(digits string) bool {
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum := 0
	double := false
	for i := len(digits) - 1; i >= 0; i-- {
		c := digits[i]
		if c < '0' || c > '9' {
			return false
		}
		n := int(c - '0')
		if double {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		double = !double
	}
	return sum%10 == 0
}

func stripSeparators(s string) string {
	return strings.NewReplacer(" ", "", "-", "").Replace(s)
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}
