package actioncontract

import (
	"encoding/json"
	"strings"
	"testing"
)

func mustParams(t *testing.T, raw string) Parameters {
	t.Helper()
	p, err := ParametersFromJSON([]byte(raw))
	if err != nil {
		t.Fatalf("ParametersFromJSON(%s): %v", raw, err)
	}
	return p
}

func mustHash(t *testing.T, p Parameters) string {
	t.Helper()
	h, err := p.Hash()
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	return h
}

// The hash must not depend on how the caller happened to order object keys.
// If it did, an identical payload would produce different evidence on different
// runs and drift/replay checks would be meaningless.
func TestHashIsIndependentOfKeyOrder(t *testing.T) {
	variants := []string{
		`{"amount_minor":240000000,"account":"0123456789","currency":"NGN"}`,
		`{"account":"0123456789","amount_minor":240000000,"currency":"NGN"}`,
		`{"currency":"NGN","account":"0123456789","amount_minor":240000000}`,
	}
	want := mustHash(t, mustParams(t, variants[0]))
	for _, v := range variants[1:] {
		if got := mustHash(t, mustParams(t, v)); got != want {
			t.Errorf("hash differs by key order:\n  %s -> %s\n  want %s", v, got, want)
		}
	}
}

// Nested objects must canonicalize too, not just the top level.
func TestHashIsIndependentOfNestedKeyOrder(t *testing.T) {
	a := mustParams(t, `{"outer":{"b":2,"a":1},"list":[{"y":1,"x":2}]}`)
	b := mustParams(t, `{"list":[{"x":2,"y":1}],"outer":{"a":1,"b":2}}`)
	if mustHash(t, a) != mustHash(t, b) {
		t.Errorf("nested key order changed the hash")
	}
}

// Array order is semantic and must change the hash.
func TestHashDependsOnArrayOrder(t *testing.T) {
	a := mustParams(t, `{"recipients":["alice","bob"]}`)
	b := mustParams(t, `{"recipients":["bob","alice"]}`)
	if mustHash(t, a) == mustHash(t, b) {
		t.Error("reordering an array did not change the hash; array order is meaningful")
	}
}

// Repeated hashing of a Go map must be stable despite randomized map iteration.
func TestHashIsStableAcrossRuns(t *testing.T) {
	m := map[string]any{
		"amount_minor": json.Number("240000000"),
		"account":      "0123456789",
		"currency":     "NGN",
		"meta":         map[string]any{"z": 1, "a": 2, "m": 3},
	}
	p, err := ParametersFromMap(m)
	if err != nil {
		t.Fatalf("ParametersFromMap: %v", err)
	}
	want := mustHash(t, p)
	for i := 0; i < 200; i++ {
		p2, err := ParametersFromMap(m)
		if err != nil {
			t.Fatalf("ParametersFromMap: %v", err)
		}
		if got := mustHash(t, p2); got != want {
			t.Fatalf("hash unstable on iteration %d: got %s want %s", i, got, want)
		}
	}
}

// Large integers must survive canonicalization exactly. Round-tripping through
// float64 would collide these two amounts, which for a money field is a
// vulnerability rather than a rounding artefact.
func TestLargeIntegersAreNotConflated(t *testing.T) {
	a := mustParams(t, `{"amount_minor":10000000000000001}`)
	b := mustParams(t, `{"amount_minor":10000000000000000}`)
	if mustHash(t, a) == mustHash(t, b) {
		t.Error("two distinct large integers produced the same hash; numeric precision was lost")
	}
	canon, err := a.Canonical()
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	if !strings.Contains(string(canon), "10000000000000001") {
		t.Errorf("numeric literal not preserved verbatim: %s", canon)
	}
}

// Numeric literals are preserved as written; 1.0 and 1 are different payloads
// downstream, so they must be different hashes.
func TestNumericLiteralsPreservedVerbatim(t *testing.T) {
	a := mustParams(t, `{"n":1}`)
	b := mustParams(t, `{"n":1.0}`)
	if mustHash(t, a) == mustHash(t, b) {
		t.Error("1 and 1.0 hashed identically; the literal was normalized away")
	}
}

// Unicode must not be normalized: the hash binds the exact bytes forwarded
// downstream, and normalizing would let two different payloads share evidence.
func TestUnicodeIsNotNormalized(t *testing.T) {
	// U+00E9 (precomposed e-acute) vs U+0065 U+0301 (e + combining acute).
	a := mustParams(t, "{\"name\":\"café\"}")
	b := mustParams(t, "{\"name\":\"café\"}")
	if mustHash(t, a) == mustHash(t, b) {
		t.Error("unicode was normalized; distinct byte sequences must hash distinctly")
	}
}

func TestParametersRejectsNonObjects(t *testing.T) {
	for _, raw := range []string{`[1,2,3]`, `"a string"`, `42`, `true`, `null`} {
		if _, err := ParametersFromJSON([]byte(raw)); err == nil {
			t.Errorf("ParametersFromJSON(%s) accepted a non-object", raw)
		}
	}
}

func TestParametersRejectsMalformedInput(t *testing.T) {
	cases := map[string]string{
		"invalid json":  `{"a":}`,
		"trailing data": `{"a":1} {"b":2}`,
		"unterminated":  `{"a":1`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParametersFromJSON([]byte(raw)); err == nil {
				t.Errorf("accepted malformed input %q", raw)
			}
		})
	}
}

func TestParametersRejectsInvalidUTF8(t *testing.T) {
	if _, err := ParametersFromJSON([]byte{'{', '"', 0xff, 0xfe, '"', ':', '1', '}'}); err == nil {
		t.Error("accepted invalid UTF-8")
	}
}

func TestEmptyParameters(t *testing.T) {
	for _, raw := range []string{``, `   `, `{}`} {
		p, err := ParametersFromJSON([]byte(raw))
		if err != nil {
			t.Fatalf("ParametersFromJSON(%q): %v", raw, err)
		}
		if !p.IsZero() {
			t.Errorf("ParametersFromJSON(%q) should be zero", raw)
		}
		if got := string(p.Raw()); got != "{}" {
			t.Errorf("Raw() = %s, want {}", got)
		}
	}
	// All empty forms must agree on a hash.
	h1 := mustHash(t, mustParams(t, ``))
	h2 := mustHash(t, mustParams(t, `{}`))
	if h1 != h2 {
		t.Errorf("empty forms hashed differently: %s vs %s", h1, h2)
	}
}

// Raw must not hand out a slice aliasing internal state.
func TestRawDoesNotAliasInternalState(t *testing.T) {
	p := mustParams(t, `{"a":1}`)
	before := mustHash(t, p)
	raw := p.Raw()
	for i := range raw {
		raw[i] = 'X'
	}
	if after := mustHash(t, p); after != before {
		t.Error("mutating the slice returned by Raw changed the parameters")
	}
}

// Control characters must be escaped, not emitted literally, or the canonical
// form is not valid JSON.
func TestControlCharactersAreEscaped(t *testing.T) {
	p := mustParams(t, `{"a":"line1\u0001line2"}`)
	canon, err := p.Canonical()
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	if !strings.Contains(string(canon), `\u0001`) {
		t.Errorf("control character not escaped: %q", canon)
	}
	var sink any
	if err := json.Unmarshal(canon, &sink); err != nil {
		t.Errorf("canonical form is not valid JSON: %v (%q)", err, canon)
	}
}

// A raw, unescaped control byte is malformed JSON and must be rejected at the
// door rather than silently repaired.
func TestRawControlBytesRejected(t *testing.T) {
	raw := []byte("{\"a\":\"line1\x01line2\"}")
	if _, err := ParametersFromJSON(raw); err == nil {
		t.Error("accepted a raw control byte inside a JSON string")
	}
}

// The canonical encoding must always parse as JSON, whatever went in.
func TestCanonicalIsAlwaysValidJSON(t *testing.T) {
	inputs := []string{
		`{"a":1}`,
		`{"nested":{"deep":{"deeper":[1,2,{"x":"y"}]}}}`,
		`{"quotes":"he said \"hi\"","back\\slash":"a\\b"}`,
		`{"tab":"a\tb","nl":"a\nb","cr":"a\rb"}`,
		`{"unicode":"é中文"}`,
		`{"empty_obj":{},"empty_arr":[],"null":null,"bool":false}`,
	}
	for _, in := range inputs {
		p := mustParams(t, in)
		canon, err := p.Canonical()
		if err != nil {
			t.Fatalf("Canonical(%s): %v", in, err)
		}
		var sink any
		if err := json.Unmarshal(canon, &sink); err != nil {
			t.Errorf("Canonical(%s) = %s, not valid JSON: %v", in, canon, err)
		}
	}
}

// Canonicalizing an already-canonical document must be a no-op.
func TestCanonicalIsIdempotent(t *testing.T) {
	p := mustParams(t, `{"b":2,"a":{"d":4,"c":3}}`)
	once, err := p.Canonical()
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	p2 := mustParams(t, string(once))
	twice, err := p2.Canonical()
	if err != nil {
		t.Fatalf("Canonical (second pass): %v", err)
	}
	if string(once) != string(twice) {
		t.Errorf("canonicalization is not idempotent:\n  once:  %s\n  twice: %s", once, twice)
	}
}

func TestParametersJSONRoundTrip(t *testing.T) {
	type envelope struct {
		Params Parameters `json:"params"`
	}
	in := envelope{Params: mustParams(t, `{"amount_minor":100,"to":"acct-1"}`)}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var out envelope
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if mustHash(t, in.Params) != mustHash(t, out.Params) {
		t.Error("parameters did not survive a JSON round trip with the same hash")
	}
}

func TestUnmarshalRejectsNonObject(t *testing.T) {
	var p Parameters
	if err := json.Unmarshal([]byte(`[1,2]`), &p); err == nil {
		t.Error("UnmarshalJSON accepted a non-object")
	}
}

func BenchmarkParametersHash(b *testing.B) {
	p, err := ParametersFromJSON([]byte(
		`{"amount_minor":240000000,"account":"0123456789","currency":"NGN",` +
			`"reference":"txn-8837-aa","meta":{"channel":"whatsapp","retry":0}}`))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := p.Hash(); err != nil {
			b.Fatal(err)
		}
	}
}
