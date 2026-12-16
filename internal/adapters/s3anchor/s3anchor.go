// Package s3anchor publishes evidence anchors to Amazon S3 (or an
// S3-compatible store) under Object Lock, so a published anchor cannot be
// altered or deleted for its retention period — not by an attacker on the
// RuntimeX host, and in COMPLIANCE mode not even by the bucket's own
// administrators.
//
// That is what finally puts the anchor out of reach of whoever controls the
// evidence log. A local anchor file on a compromised host can be rewritten
// alongside the log; a signed anchor cannot be forged but could still be
// deleted; an Object-Locked anchor can be neither.
//
// # What each upload guarantees
//
//   - Object Lock retention (COMPLIANCE by default) with an explicit
//     retain-until date on every object.
//   - If-None-Match: * — an upload never overwrites an existing object.
//   - A SHA-256 checksum header, verified by S3 on receipt.
//   - The body is the same JSON-lines format as the local anchor file, so an
//     auditor can download the objects, concatenate them and run
//     `runtimex verify -anchors`.
//
// Requirements on the bucket (configured by its owner, not by RuntimeX):
// Object Lock enabled at creation, and credentials allowed s3:PutObject and
// s3:PutObjectRetention. RuntimeX needs no read or delete permission, and
// should not be given any.
package s3anchor

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/chrisokeke147/runtimex/internal/enforcement/evidence"
)

// Retention modes S3 Object Lock supports.
const (
	ModeCompliance = "COMPLIANCE" // nobody, including the root account, can shorten or remove it
	ModeGovernance = "GOVERNANCE" // principals with a bypass permission can
)

// Config describes the bucket anchors are published to.
type Config struct {
	Bucket string
	Region string
	Prefix string // key prefix, e.g. "runtimex/prod/"

	// RetainDays is how long each anchor object is locked. Pick at least your
	// evidence retention obligation.
	RetainDays int
	// Mode is COMPLIANCE (default) or GOVERNANCE.
	Mode string

	// Endpoint overrides the AWS endpoint for an S3-compatible store (e.g.
	// MinIO). With it, requests are path-style: <endpoint>/<bucket>/<key>.
	Endpoint string
	// AllowInsecureHTTP permits an http:// Endpoint on a loopback host, for
	// local development against MinIO only.
	AllowInsecureHTTP bool

	Credentials Credentials
	Timeout     time.Duration
}

var bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
var regionName = regexp.MustCompile(`^[a-z0-9-]{2,32}$`)

// Validate checks the configuration and fills in defaults.
func (c *Config) Validate() error {
	if !bucketName.MatchString(c.Bucket) || strings.Contains(c.Bucket, "..") {
		return errors.New("s3anchor: invalid bucket name")
	}
	if !regionName.MatchString(c.Region) {
		return errors.New("s3anchor: a region such as eu-west-1 is required")
	}
	if c.RetainDays < 1 {
		return errors.New("s3anchor: retention must be at least 1 day")
	}
	if c.Mode == "" {
		c.Mode = ModeCompliance
	}
	if c.Mode != ModeCompliance && c.Mode != ModeGovernance {
		return fmt.Errorf("s3anchor: mode must be %s or %s", ModeCompliance, ModeGovernance)
	}
	if c.Credentials.AccessKeyID == "" || c.Credentials.SecretAccessKey == "" {
		return errors.New("s3anchor: AWS credentials are required")
	}
	if strings.Contains(c.Prefix, "..") || strings.HasPrefix(c.Prefix, "/") {
		return errors.New("s3anchor: prefix must be a relative key prefix")
	}
	if c.Endpoint != "" {
		u, err := url.Parse(c.Endpoint)
		if err != nil || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") {
			return errors.New("s3anchor: endpoint must be a bare scheme://host[:port]")
		}
		switch u.Scheme {
		case "https":
		case "http":
			if !c.AllowInsecureHTTP || !isLoopback(u.Hostname()) {
				return errors.New("s3anchor: endpoint must be https (plain http only for a loopback host in development)")
			}
		default:
			return errors.New("s3anchor: endpoint must be https")
		}
	}
	if c.Timeout <= 0 {
		c.Timeout = 30 * time.Second
	}
	return nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Anchorer publishes anchors to S3 under Object Lock. It implements
// evidence.Anchorer.
type Anchorer struct {
	cfg    Config
	client *http.Client
	now    func() time.Time
}

// Option customises an Anchorer.
type Option func(*Anchorer)

// WithHTTPClient replaces the HTTP client (tests). Redirects are still refused.
func WithHTTPClient(c *http.Client) Option {
	return func(a *Anchorer) {
		cp := *c
		a.client = &cp
	}
}

// WithClock overrides the clock (tests).
func WithClock(now func() time.Time) Option { return func(a *Anchorer) { a.now = now } }

// New validates the configuration and builds an Anchorer.
func New(cfg Config, opts ...Option) (*Anchorer, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	a := &Anchorer{cfg: cfg, client: &http.Client{}, now: time.Now}
	for _, o := range opts {
		o(a)
	}
	a.client.Timeout = cfg.Timeout
	// A signed request must go only where it was signed for.
	a.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return a, nil
}

var _ evidence.Anchorer = (*Anchorer)(nil)

// ErrExists reports that the target object already exists; nothing was
// overwritten.
var ErrExists = errors.New("s3anchor: an object already exists at that key; nothing was overwritten")

// Publish writes the anchors as one locked object and returns its key via the
// error-free path. It never overwrites.
func (a *Anchorer) Publish(ctx context.Context, anchors []evidence.Anchor) error {
	_, err := a.PublishKey(ctx, anchors)
	return err
}

// PublishKey is Publish, also returning the object key written.
func (a *Anchorer) PublishKey(ctx context.Context, anchors []evidence.Anchor) (string, error) {
	if len(anchors) == 0 {
		return "", errors.New("s3anchor: nothing to publish")
	}
	var body bytes.Buffer
	for _, an := range anchors {
		line, err := json.Marshal(an)
		if err != nil {
			return "", fmt.Errorf("s3anchor: cannot encode anchor: %w", err)
		}
		body.Write(line)
		body.WriteByte('\n')
	}

	now := a.now().UTC()
	suffix := make([]byte, 4)
	if _, err := rand.Read(suffix); err != nil {
		return "", fmt.Errorf("s3anchor: cannot generate key suffix: %w", err)
	}
	key := a.cfg.Prefix + "anchors/" + now.Format("20060102T150405.000000000Z") + "-" + hex.EncodeToString(suffix) + ".jsonl"

	target, host := a.objectURL(key)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, target, bytes.NewReader(body.Bytes()))
	if err != nil {
		return "", fmt.Errorf("s3anchor: cannot build request: %w", err)
	}
	req.Host = host

	sum := sha256.Sum256(body.Bytes())
	payloadHash := hex.EncodeToString(sum[:])
	retainUntil := now.Add(time.Duration(a.cfg.RetainDays) * 24 * time.Hour).Format(time.RFC3339)

	req.Header.Set("Content-Type", "application/x-ndjson")
	req.Header.Set("If-None-Match", "*")
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	req.Header.Set("X-Amz-Checksum-Sha256", base64.StdEncoding.EncodeToString(sum[:]))
	req.Header.Set("X-Amz-Sdk-Checksum-Algorithm", "SHA256")
	req.Header.Set("X-Amz-Object-Lock-Mode", a.cfg.Mode)
	req.Header.Set("X-Amz-Object-Lock-Retain-Until-Date", retainUntil)
	req.ContentLength = int64(body.Len())

	sign(req, a.cfg.Credentials, a.cfg.Region, "s3", payloadHash, now)

	resp, err := a.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("s3anchor: upload failed: %w", err)
	}
	defer resp.Body.Close()
	detail, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return key, nil
	case resp.StatusCode == http.StatusPreconditionFailed:
		return "", ErrExists
	default:
		return "", fmt.Errorf("s3anchor: upload rejected with HTTP %d: %s", resp.StatusCode, s3ErrorCode(detail))
	}
}

// objectURL returns the request URL and Host for a key: virtual-hosted style
// against AWS, path style against a custom endpoint.
func (a *Anchorer) objectURL(key string) (string, string) {
	escaped := uriEncode(key, false)
	if a.cfg.Endpoint != "" {
		u, _ := url.Parse(a.cfg.Endpoint)
		return u.Scheme + "://" + u.Host + "/" + a.cfg.Bucket + "/" + escaped, u.Host
	}
	host := a.cfg.Bucket + ".s3." + a.cfg.Region + ".amazonaws.com"
	return "https://" + host + "/" + escaped, host
}

var s3Code = regexp.MustCompile(`<Code>([A-Za-z]+)</Code>`)

// s3ErrorCode extracts S3's error code (e.g. "InvalidRequest") from an error
// body, without echoing the rest of it.
func s3ErrorCode(body []byte) string {
	if m := s3Code.FindSubmatch(body); m != nil {
		return string(m[1])
	}
	return "unknown error"
}
