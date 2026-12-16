// Package semanticdetect is an HTTP prompt-injection classifier for the
// semantic screener (internal/enforcement/semantic).
//
// It speaks a deliberately small, vendor-neutral contract, so any classifier —
// a hosted service, a self-hosted model such as a PromptGuard deployment, or a
// shim in front of either — can be plugged in:
//
//	POST <url>
//	Content-Type: application/json
//	{"text": "<content the agent read>"}
//
//	200 OK
//	{"injection": true, "score": 0.93, "label": "instruction_override"}
//
// Sending content to a classifier is a data flow: the text the agent read leaves
// RuntimeX. It is therefore opt-in (configured only when you set an endpoint),
// HTTPS-only, never logged, and truncated to a bounded size.
package semanticdetect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/chrisokeke147/runtimex/internal/enforcement/semantic"
)

// Defaults.
const (
	DefaultMaxTextBytes     = 64 << 10
	DefaultMaxResponseBytes = 64 << 10
	DefaultTimeout          = 5 * time.Second
)

// Config describes the classifier endpoint.
type Config struct {
	URL string
	// Token, if set, is sent as AuthHeader: AuthPrefix + Token
	// (default "Authorization: Bearer <token>").
	Token      string
	AuthHeader string
	AuthPrefix string

	MaxTextBytes int
	Timeout      time.Duration
	// AllowInsecureHTTP permits http:// to a loopback host, for a locally
	// running classifier in development.
	AllowInsecureHTTP bool
}

// Classifier implements semantic.Classifier over HTTP.
type Classifier struct {
	cfg    Config
	client *http.Client
}

var _ semantic.Classifier = (*Classifier)(nil)

// New validates the configuration and builds a Classifier.
func New(cfg Config, rt http.RoundTripper) (*Classifier, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Host == "" {
		return nil, errors.New("semanticdetect: an absolute classifier URL is required")
	}
	if u.User != nil {
		return nil, errors.New("semanticdetect: the URL must not contain credentials; use the token setting")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !cfg.AllowInsecureHTTP || !isLoopback(u.Hostname()) {
			return nil, errors.New("semanticdetect: the classifier URL must be https (plain http only for a loopback host in development)")
		}
	default:
		return nil, errors.New("semanticdetect: the classifier URL must be https")
	}
	if cfg.AuthHeader == "" {
		cfg.AuthHeader = "Authorization"
	}
	if cfg.AuthPrefix == "" && strings.EqualFold(cfg.AuthHeader, "Authorization") {
		cfg.AuthPrefix = "Bearer "
	}
	if strings.ContainsAny(cfg.Token+cfg.AuthPrefix+cfg.AuthHeader, "\r\n") {
		return nil, errors.New("semanticdetect: header values contain a line break")
	}
	if cfg.MaxTextBytes <= 0 {
		cfg.MaxTextBytes = DefaultMaxTextBytes
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if rt == nil {
		rt = http.DefaultTransport
	}
	return &Classifier{cfg: cfg, client: &http.Client{
		Transport: rt,
		Timeout:   cfg.Timeout,
		// Content must reach only the configured classifier.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// truncate cuts s to at most n bytes on a rune boundary. Long documents are
// judged on their beginning; an attacker can pad past the limit, which is one
// reason this is a signal and not a control.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for !utf8.ValidString(s) && len(s) > 0 {
		s = s[:len(s)-1]
	}
	return s
}

// Classify implements semantic.Classifier.
func (c *Classifier) Classify(ctx context.Context, text string) (semantic.Result, error) {
	body, err := json.Marshal(map[string]string{"text": truncate(text, c.cfg.MaxTextBytes)})
	if err != nil {
		return semantic.Result{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return semantic.Result{}, errors.New("semanticdetect: cannot build request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if c.cfg.Token != "" {
		req.Header.Set(c.cfg.AuthHeader, c.cfg.AuthPrefix+c.cfg.Token)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return semantic.Result{}, fmt.Errorf("semanticdetect: classifier unreachable: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, DefaultMaxResponseBytes+1))
	if err != nil {
		return semantic.Result{}, err
	}
	if len(data) > DefaultMaxResponseBytes {
		return semantic.Result{}, errors.New("semanticdetect: classifier response too large")
	}
	if resp.StatusCode != http.StatusOK {
		return semantic.Result{}, fmt.Errorf("semanticdetect: classifier returned HTTP %d", resp.StatusCode)
	}
	var out struct {
		Injection *bool   `json:"injection"`
		Score     float64 `json:"score"`
		Label     string  `json:"label"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.Injection == nil {
		return semantic.Result{}, errors.New(`semanticdetect: classifier response must be {"injection": bool, "score": number}`)
	}
	if out.Score < 0 || out.Score > 1 {
		return semantic.Result{}, errors.New("semanticdetect: score must be between 0 and 1")
	}
	if len(out.Label) > 64 {
		out.Label = out.Label[:64]
	}
	return semantic.Result{Injection: *out.Injection, Score: out.Score, Label: out.Label}, nil
}
