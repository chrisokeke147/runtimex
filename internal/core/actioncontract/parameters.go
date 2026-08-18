package actioncontract

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"unicode/utf8"
)

// Parameters holds the operation's arguments as received.
//
// The raw bytes are preserved verbatim. Canonicalization happens only when
// hashing, so that what RuntimeX forwards downstream is byte-identical to what
// the caller submitted and what the decision attests to.
type Parameters struct {
	raw json.RawMessage
}

// ParametersFromJSON builds Parameters from a raw JSON document.
//
// The document must be a JSON object: operation arguments are named, and
// allowing a bare array or scalar would make parameter-path policy conditions
// (params.amount_minor) meaningless.
func ParametersFromJSON(b []byte) (Parameters, error) {
	if len(bytes.TrimSpace(b)) == 0 {
		return Parameters{raw: json.RawMessage("{}")}, nil
	}
	if !utf8.Valid(b) {
		return Parameters{}, fmt.Errorf("parameters: not valid UTF-8")
	}
	var probe any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&probe); err != nil {
		return Parameters{}, fmt.Errorf("parameters: invalid JSON: %w", err)
	}
	if dec.More() {
		return Parameters{}, fmt.Errorf("parameters: trailing data after JSON value")
	}
	if _, ok := probe.(map[string]any); !ok {
		return Parameters{}, fmt.Errorf("parameters: must be a JSON object, got %T", probe)
	}
	cp := make([]byte, len(b))
	copy(cp, b)
	return Parameters{raw: cp}, nil
}

// ParametersFromMap builds Parameters from a Go map.
func ParametersFromMap(m map[string]any) (Parameters, error) {
	if m == nil {
		return Parameters{raw: json.RawMessage("{}")}, nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return Parameters{}, fmt.Errorf("parameters: cannot encode map: %w", err)
	}
	return ParametersFromJSON(b)
}

// Raw returns the parameters exactly as supplied.
func (p Parameters) Raw() json.RawMessage {
	if len(p.raw) == 0 {
		return json.RawMessage("{}")
	}
	out := make([]byte, len(p.raw))
	copy(out, p.raw)
	return out
}

// IsZero reports whether the parameters are empty or unset.
func (p Parameters) IsZero() bool {
	return len(bytes.TrimSpace(p.raw)) == 0 || bytes.Equal(bytes.TrimSpace(p.raw), []byte("{}"))
}

// Canonical returns a deterministic encoding of the parameters.
//
// Determinism is the whole point: the same logical payload must produce the
// same bytes on any machine, in any map iteration order, so that
// ParametersHash is stable and comparable.
//
// The encoding sorts object keys by UTF-8 byte order, emits no insignificant
// whitespace, and preserves numeric literals exactly as written (via
// json.Number) rather than round-tripping through float64. Round-tripping would
// let 10000000000000001 and 10000000000000000 collide — unacceptable when the
// field is an amount in minor units.
//
// Unicode is deliberately NOT normalized. Normalizing would make two different
// byte sequences hash identically, and the hash must bind the exact payload
// that will be sent downstream, not a canonicalized approximation of it.
func (p Parameters) Canonical() ([]byte, error) {
	if p.IsZero() {
		return []byte("{}"), nil
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(p.raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("parameters: invalid JSON: %w", err)
	}
	var buf bytes.Buffer
	if err := canonicalize(v, &buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Hash returns the hex SHA-256 of the canonical encoding.
func (p Parameters) Hash() (string, error) {
	c, err := p.Canonical()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(c)
	return hex.EncodeToString(sum[:]), nil
}

// MarshalJSON makes Parameters transparent when embedded in a larger document.
func (p Parameters) MarshalJSON() ([]byte, error) { return p.Raw(), nil }

// UnmarshalJSON validates on the way in, so an invalid payload cannot enter the
// domain model through deserialization.
func (p *Parameters) UnmarshalJSON(b []byte) error {
	parsed, err := ParametersFromJSON(b)
	if err != nil {
		return err
	}
	*p = parsed
	return nil
}

// canonicalize writes v to buf in canonical form.
func canonicalize(v any, buf *bytes.Buffer) error {
	switch t := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if t {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		// Preserved verbatim: the literal the caller sent is the literal we hash.
		buf.WriteString(t.String())
	case string:
		writeCanonicalString(t, buf)
	case []any:
		buf.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := canonicalize(e, buf); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys) // byte-order sort; Go string comparison is bytewise
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalString(k, buf)
			buf.WriteByte(':')
			if err := canonicalize(t[k], buf); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		// Unreachable for values decoded with UseNumber, but an explicit error
		// beats a silently wrong hash if that ever changes.
		return fmt.Errorf("parameters: cannot canonicalize %T", v)
	}
	return nil
}

// writeCanonicalString emits a JSON string with a fixed escaping policy.
//
// encoding/json is not used here because its HTML escaping is configurable and
// its output has changed across Go versions. A hash that depends on the
// standard library's escaping preferences is not a stable hash.
func writeCanonicalString(s string, buf *bytes.Buffer) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		default:
			if r < 0x20 {
				buf.WriteString(`\u`)
				buf.WriteString(fmt.Sprintf("%04x", r))
				continue
			}
			if r == utf8.RuneError {
				// Invalid UTF-8 was rejected at construction; if it appears
				// here the input path changed, so make it visible rather than
				// silently emitting a replacement character.
				buf.WriteString(strconv.QuoteRune(r))
				continue
			}
			buf.WriteRune(r)
		}
	}
	buf.WriteByte('"')
}
