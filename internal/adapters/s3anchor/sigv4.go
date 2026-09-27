package s3anchor

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// This file implements AWS Signature Version 4 with the standard library only.
//
// RuntimeX avoids the AWS SDK on purpose: it would add a large dependency tree
// to a security product whose audit surface is kept small. SigV4 is a published,
// stable algorithm; this implementation is checked against AWS's own published
// test vectors (see sigv4_test.go), so its correctness does not rest on this
// code agreeing with itself.

// Credentials are the AWS credentials used to sign. SessionToken is set for
// temporary (STS) credentials.
type Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

const sigAlgorithm = "AWS4-HMAC-SHA256"

// EmptyPayloadHash is the SHA-256 of an empty body.
const EmptyPayloadHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

// signingKey derives the SigV4 signing key for a date (YYYYMMDD), region and
// service.
func signingKey(secret, date, region, service string) []byte {
	k := hmacSHA256([]byte("AWS4"+secret), date)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, service)
	return hmacSHA256(k, "aws4_request")
}

// uriEncode percent-encodes per SigV4: unreserved characters stay, everything
// else is %XX (uppercase); '/' is kept when encodeSlash is false (paths).
func uriEncode(s string, encodeSlash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z', '0' <= c && c <= '9',
			c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(c)
		case c == '/' && !encodeSlash:
			b.WriteByte(c)
		default:
			b.WriteString("%" + strings.ToUpper(hex.EncodeToString([]byte{c})))
		}
	}
	return b.String()
}

func canonicalQuery(q url.Values) string {
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			parts = append(parts, uriEncode(k, true)+"="+uriEncode(v, true))
		}
	}
	return strings.Join(parts, "&")
}

// canonicalHeaders returns the canonical header block and the signed-header
// list. Every header present on the request is signed, plus Host.
func canonicalHeaders(r *http.Request) (string, string) {
	vals := map[string]string{"host": r.Host}
	if r.Host == "" {
		vals["host"] = r.URL.Host
	}
	for name, v := range r.Header {
		ln := strings.ToLower(name)
		if ln == "authorization" {
			continue
		}
		trimmed := make([]string, len(v))
		for i, x := range v {
			trimmed[i] = strings.Join(strings.Fields(x), " ")
		}
		vals[ln] = strings.Join(trimmed, ",")
	}
	names := make([]string, 0, len(vals))
	for n := range vals {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		b.WriteString(n + ":" + vals[n] + "\n")
	}
	return b.String(), strings.Join(names, ";")
}

// canonicalRequest builds the SigV4 canonical request.
func canonicalRequest(r *http.Request, payloadHash string) (string, string) {
	path := r.URL.EscapedPath()
	if u, err := url.PathUnescape(path); err == nil {
		path = uriEncode(u, false)
	}
	if path == "" {
		path = "/"
	}
	headers, signed := canonicalHeaders(r)
	return strings.Join([]string{
		r.Method,
		path,
		canonicalQuery(r.URL.Query()),
		headers,
		signed,
		payloadHash,
	}, "\n"), signed
}

// sign adds X-Amz-Date (and the session token, if any) and an Authorization
// header to r. payloadHash is the hex SHA-256 of the body.
func sign(r *http.Request, creds Credentials, region, service, payloadHash string, now time.Time) {
	now = now.UTC()
	amzDate := now.Format("20060102T150405Z")
	date := now.Format("20060102")
	r.Header.Set("X-Amz-Date", amzDate)
	if creds.SessionToken != "" {
		r.Header.Set("X-Amz-Security-Token", creds.SessionToken)
	}

	creq, signed := canonicalRequest(r, payloadHash)
	scope := date + "/" + region + "/" + service + "/aws4_request"
	sum := sha256.Sum256([]byte(creq))
	toSign := strings.Join([]string{sigAlgorithm, amzDate, scope, hex.EncodeToString(sum[:])}, "\n")
	sig := hex.EncodeToString(hmacSHA256(signingKey(creds.SecretAccessKey, date, region, service), toSign))

	r.Header.Set("Authorization", sigAlgorithm+" Credential="+creds.AccessKeyID+"/"+scope+
		", SignedHeaders="+signed+", Signature="+sig)
}
