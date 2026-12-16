package s3anchor

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chrisokeke147/runtimex/internal/enforcement/evidence"
)

var testCreds = Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: exampleSecret}

// fakeS3 accepts PUTs, verifies each signature the way S3 does (from the
// SignedHeaders the client declared), and records what it stored.
type fakeS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
	headers map[string]http.Header
	status  int // forced response status, 0 = normal
	t       *testing.T
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if f.status != 0 {
		w.WriteHeader(f.status)
		_, _ = w.Write([]byte(`<Error><Code>AccessDenied</Code><Message>secret detail</Message></Error>`))
		return
	}
	if err := verifySignature(r, body); err != nil {
		f.t.Errorf("signature check failed: %v", err)
		w.WriteHeader(http.StatusForbidden)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, exists := f.objects[r.URL.Path]; exists && r.Header.Get("If-None-Match") == "*" {
		w.WriteHeader(http.StatusPreconditionFailed)
		return
	}
	if f.objects == nil {
		f.objects, f.headers = map[string][]byte{}, map[string]http.Header{}
	}
	f.objects[r.URL.Path] = body
	f.headers[r.URL.Path] = r.Header.Clone()
	w.WriteHeader(http.StatusOK)
}

// verifySignature recomputes SigV4 over only the headers the client listed as
// signed — exactly what S3 does — and compares.
func verifySignature(r *http.Request, body []byte) error {
	auth := r.Header.Get("Authorization")
	parts := map[string]string{}
	for _, p := range strings.Split(strings.TrimPrefix(auth, sigAlgorithm+" "), ", ") {
		k, v, _ := strings.Cut(p, "=")
		parts[k] = v
	}
	signed := strings.Split(parts["SignedHeaders"], ";")
	sum := sha256.Sum256(body)
	if r.Header.Get("X-Amz-Content-Sha256") != hex.EncodeToString(sum[:]) {
		return errors.New("payload hash header does not match the body")
	}

	clone, _ := http.NewRequest(r.Method, "http://"+r.Host+r.URL.RequestURI(), nil)
	clone.Host = r.Host
	for _, h := range signed {
		if h == "host" {
			continue
		}
		clone.Header[http.CanonicalHeaderKey(h)] = r.Header.Values(h)
	}
	at, err := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
	if err != nil {
		return err
	}
	creds := testCreds
	creds.SessionToken = r.Header.Get("X-Amz-Security-Token")
	sign(clone, creds, "eu-west-1", "s3", hex.EncodeToString(sum[:]), at)
	if clone.Header.Get("Authorization") != auth {
		return errors.New("signature mismatch")
	}
	sort.Strings(signed)
	for _, must := range []string{"host", "if-none-match", "x-amz-checksum-sha256", "x-amz-content-sha256",
		"x-amz-date", "x-amz-object-lock-mode", "x-amz-object-lock-retain-until-date"} {
		if i := sort.SearchStrings(signed, must); i >= len(signed) || signed[i] != must {
			return errors.New("header not covered by the signature: " + must)
		}
	}
	return nil
}

var fixedNow = time.Date(2026, 9, 27, 10, 0, 0, 0, time.UTC)

// anchorPrefix is where an object published at fixedNow lands.
const anchorPrefix = "prod/anchors/" + "20260927T100000"

func anchorerFor(t *testing.T, srv *httptest.Server, mutate func(*Config)) *Anchorer {
	t.Helper()
	cfg := Config{
		Bucket: "rtx-evidence", Region: "eu-west-1", Prefix: "prod/",
		RetainDays: 400, Endpoint: srv.URL, AllowInsecureHTTP: true, Credentials: testCreds,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	a, err := New(cfg, WithClock(func() time.Time { return fixedNow }))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return a
}

func sampleAnchors() []evidence.Anchor {
	return []evidence.Anchor{
		{Tenant: "ten_a", Sequence: 3, Count: 3, Head: "aa", MerkleRoot: "bb", AnchoredAt: "2026-09-27T10:00:00Z", KeyID: "k1", Signature: "cc"},
		{Tenant: "ten_b", Sequence: 1, Count: 1, Head: "dd", MerkleRoot: "ee", AnchoredAt: "2026-09-27T10:00:00Z"},
	}
}

func TestPublishWritesLockedSignedObject(t *testing.T) {
	fake := &fakeS3{t: t}
	srv := httptest.NewServer(fake)
	defer srv.Close()

	objectName, err := anchorerFor(t, srv, nil).PublishKey(context.Background(), sampleAnchors())
	if err != nil {
		t.Fatalf("publish: %v", err)
	}
	if !strings.HasPrefix(objectName, anchorPrefix) || !strings.HasSuffix(objectName, ".jsonl") {
		t.Errorf("unexpected object name %q", objectName)
	}
	path := "/rtx-evidence/" + objectName
	h := fake.headers[path]
	if h == nil {
		t.Fatalf("no object at %s", path)
	}
	if h.Get("X-Amz-Object-Lock-Mode") != ModeCompliance {
		t.Errorf("lock mode = %q", h.Get("X-Amz-Object-Lock-Mode"))
	}
	if got, want := h.Get("X-Amz-Object-Lock-Retain-Until-Date"), "2027-11-01T10:00:00Z"; got != want {
		t.Errorf("retain-until = %s, want %s (400 days)", got, want)
	}
	if h.Get("If-None-Match") != "*" {
		t.Error("upload may overwrite: If-None-Match missing")
	}
	body := fake.objects[path]
	sum := sha256.Sum256(body)
	if h.Get("X-Amz-Checksum-Sha256") != base64.StdEncoding.EncodeToString(sum[:]) {
		t.Error("checksum header does not match the body")
	}

	// The object is the anchor-file format: it parses back to the anchors,
	// signatures included, so an auditor can verify from the bucket alone.
	var got []evidence.Anchor
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		var a evidence.Anchor
		if err := json.Unmarshal(sc.Bytes(), &a); err != nil {
			t.Fatalf("object line is not an anchor: %v", err)
		}
		got = append(got, a)
	}
	if len(got) != 2 || got[0] != sampleAnchors()[0] {
		t.Fatalf("round-tripped anchors differ: %+v", got)
	}
}

func TestSessionTokenIsSigned(t *testing.T) {
	fake := &fakeS3{t: t}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	a := anchorerFor(t, srv, func(c *Config) { c.Credentials.SessionToken = "sts-session-token" })
	if err := a.Publish(context.Background(), sampleAnchors()); err != nil {
		t.Fatalf("publish: %v", err)
	}
	for _, h := range fake.headers {
		if h.Get("X-Amz-Security-Token") != "sts-session-token" {
			t.Error("session token not sent")
		}
		if !strings.Contains(h.Get("Authorization"), "x-amz-security-token") {
			t.Error("session token not covered by the signature")
		}
	}
}

// Two publishes in the same instant must never target the same key, or the
// second would be refused (If-None-Match) and an anchor silently lost.
func TestSameInstantPublishesGetDistinctKeys(t *testing.T) {
	fake := &fakeS3{t: t}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	a := anchorerFor(t, srv, nil) // fixed clock: both calls see the same time
	k1, err1 := a.PublishKey(context.Background(), sampleAnchors())
	k2, err2 := a.PublishKey(context.Background(), sampleAnchors())
	if err1 != nil || err2 != nil {
		t.Fatalf("publish errors: %v, %v", err1, err2)
	}
	if k1 == k2 {
		t.Fatal("two publishes produced the same key")
	}
}

func TestPreconditionFailureIsErrExists(t *testing.T) {
	fake := &fakeS3{t: t, status: http.StatusPreconditionFailed}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	if err := anchorerFor(t, srv, nil).Publish(context.Background(), sampleAnchors()); !errors.Is(err, ErrExists) {
		t.Fatalf("err = %v, want ErrExists", err)
	}
}

func TestRejectionReportsOnlyTheErrorCode(t *testing.T) {
	fake := &fakeS3{t: t, status: http.StatusForbidden}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	err := anchorerFor(t, srv, nil).Publish(context.Background(), sampleAnchors())
	if err == nil || !strings.Contains(err.Error(), "AccessDenied") {
		t.Fatalf("err = %v, want the S3 error code", err)
	}
	if strings.Contains(err.Error(), "secret detail") {
		t.Fatal("the S3 error body was echoed")
	}
}

func TestVirtualHostedURLForAWS(t *testing.T) {
	a, err := New(Config{Bucket: "rtx-evidence", Region: "eu-west-1", RetainDays: 1, Credentials: testCreds})
	if err != nil {
		t.Fatal(err)
	}
	u, host := a.objectURL("prod/anchors/x.jsonl")
	if u != "https://rtx-evidence.s3.eu-west-1.amazonaws.com/prod/anchors/x.jsonl" || host != "rtx-evidence.s3.eu-west-1.amazonaws.com" {
		t.Fatalf("url=%s host=%s", u, host)
	}
}

func TestConfigValidation(t *testing.T) {
	base := func() Config {
		return Config{Bucket: "rtx-evidence", Region: "eu-west-1", RetainDays: 30, Credentials: testCreds}
	}
	cases := map[string]func(*Config){
		"bad bucket":             func(c *Config) { c.Bucket = "Bad_Bucket" },
		"no region":              func(c *Config) { c.Region = "" },
		"zero retention":         func(c *Config) { c.RetainDays = 0 },
		"unknown mode":           func(c *Config) { c.Mode = "FOREVER" },
		"no credentials":         func(c *Config) { c.Credentials = Credentials{} },
		"absolute prefix":        func(c *Config) { c.Prefix = "/etc/" },
		"http remote endpoint":   func(c *Config) { c.Endpoint = "http://minio.example:9000"; c.AllowInsecureHTTP = true },
		"http loopback, no opt":  func(c *Config) { c.Endpoint = "http://127.0.0.1:9000" },
		"endpoint with path":     func(c *Config) { c.Endpoint = "https://s3.example/extra" },
		"endpoint with userinfo": func(c *Config) { c.Endpoint = "https://u:p@s3.example" },
	}
	for name, mutate := range cases {
		c := base()
		mutate(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c := base()
	if _, err := New(c); err != nil {
		t.Errorf("valid config rejected: %v", err)
	}
	if c.Mode != "" {
		t.Error("New mutated the caller's config")
	}
}
