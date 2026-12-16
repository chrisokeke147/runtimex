// Package httpupstream is an execution adapter that performs an authorized
// action by calling the tool's HTTP API with the RuntimeX-brokered credential.
//
// It is the piece that turns /v1/execute from a demo into a working enforcement
// path for a real provider: the agent never holds the provider credential, and
// this adapter is the only thing that ever presents it.
//
// # What it guarantees
//
//   - The credential goes to the configured endpoint and nowhere else. Redirects
//     are never followed: a 3xx is returned as the result, so neither a
//     misbehaving provider nor anyone who can influence its responses can bounce
//     the request — credential attached — to another host.
//   - HTTPS only. Plain HTTP is allowed solely for a loopback address, and only
//     when explicitly enabled for local development.
//   - The URL carries no credentials (userinfo is refused), so the secret never
//     appears in a URL, a log line, or an error message.
//   - The credential and the configured header are checked for CR/LF, so neither
//     can inject extra headers.
//   - The body sent is the canonical form of the parameters *after* obligations
//     were applied (redactions removed, caps enforced) — never the agent's
//     original payload.
//   - Every call carries an Idempotency-Key bound to the action contract, so a
//     provider that honours it cannot execute the same authorized action twice.
//   - The response is size-capped; an oversized response is an error, not a
//     truncated success.
//
// # What it does not do
//
// It does not inspect the response for secrets or PII before it reaches the
// agent, and it does not restrict which hosts an operator may configure: the
// endpoint is operator configuration, trusted like the policy itself. Agents
// influence only the parameters, never the destination.
package httpupstream

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/actioncontract"
	"github.com/chrisokeke147/runtimex/internal/enforcement/credentials"
)

// Defaults applied when a Config leaves them unset.
const (
	DefaultAuthHeader       = "Authorization"
	DefaultAuthPrefix       = "Bearer "
	DefaultTimeout          = 10 * time.Second
	DefaultMaxResponseBytes = 1 << 20 // 1 MiB
)

// OperationPlaceholder in a URL is replaced by the (path-escaped) operation
// name, so one tool can route each operation to its own path.
const OperationPlaceholder = "{operation}"

// Config describes one tool's HTTP endpoint.
type Config struct {
	// URL is the endpoint the action is POSTed to. It may contain
	// {operation}.
	URL string

	// AuthHeader and AuthPrefix shape how the credential is presented:
	// AuthHeader: AuthPrefix + credential. AuthHeader defaults to
	// "Authorization", where AuthPrefix defaults to "Bearer "; any other
	// header carries the raw credential unless AuthPrefix is set.
	AuthHeader string
	AuthPrefix string

	Timeout          time.Duration
	MaxResponseBytes int64

	// AllowInsecureHTTP permits http:// for loopback hosts only. For local
	// development against a stub provider; never for production.
	AllowInsecureHTTP bool
}

// reservedHeaders may not be used to carry the credential: overriding them
// would let a configuration corrupt the request RuntimeX constructs.
var reservedHeaders = map[string]bool{
	"host": true, "content-length": true, "content-type": true, "accept": true,
	"transfer-encoding": true, "connection": true, "idempotency-key": true,
	"user-agent": true, "x-runtimex-contract": true,
}

var headerName = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

// Validate reports whether the configuration is safe to use, and fills in
// defaults. It is run at construction, so a bad endpoint fails when it is
// configured rather than on the first money movement.
func (c *Config) Validate() error {
	if c.AuthHeader == "" {
		c.AuthHeader = DefaultAuthHeader
	}
	// "Bearer " is the default only for Authorization; a custom header such as
	// X-Api-Key carries the raw credential unless a prefix is configured.
	if c.AuthPrefix == "" && strings.EqualFold(c.AuthHeader, DefaultAuthHeader) {
		c.AuthPrefix = DefaultAuthPrefix
	}
	if c.Timeout <= 0 {
		c.Timeout = DefaultTimeout
	}
	if c.MaxResponseBytes <= 0 {
		c.MaxResponseBytes = DefaultMaxResponseBytes
	}

	u, err := url.Parse(strings.ReplaceAll(c.URL, OperationPlaceholder, "op"))
	if err != nil || u.Host == "" {
		return errors.New("httpupstream: url must be an absolute URL")
	}
	if u.User != nil {
		return errors.New("httpupstream: url must not contain credentials; they are brokered per call")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !c.AllowInsecureHTTP || !isLoopback(u.Hostname()) {
			return errors.New("httpupstream: url must be https (plain http is allowed only for a loopback host in development)")
		}
	default:
		return errors.New("httpupstream: url must be https")
	}
	if u.Fragment != "" {
		return errors.New("httpupstream: url must not contain a fragment")
	}
	if !headerName.MatchString(c.AuthHeader) || reservedHeaders[strings.ToLower(c.AuthHeader)] ||
		strings.HasPrefix(strings.ToLower(c.AuthHeader), "x-runtimex-") {
		return fmt.Errorf("httpupstream: %q cannot carry the credential", c.AuthHeader)
	}
	if strings.ContainsAny(c.AuthPrefix, "\r\n") {
		return errors.New("httpupstream: auth prefix contains a line break")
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

// Upstream calls one tool's HTTP API.
type Upstream struct {
	cfg    Config
	client *http.Client
}

// Option customises an Upstream.
type Option func(*options)

type options struct{ transport http.RoundTripper }

// WithTransport sets the HTTP transport (e.g. to trust a test server's
// certificate). The redirect policy and timeout are applied regardless.
func WithTransport(rt http.RoundTripper) Option { return func(o *options) { o.transport = rt } }

// New validates the configuration and builds an Upstream.
func New(cfg Config, opts ...Option) (*Upstream, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	var o options
	for _, fn := range opts {
		fn(&o)
	}
	rt := o.transport
	if rt == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		rt = t
	}
	return &Upstream{
		cfg: cfg,
		client: &http.Client{
			Transport: rt,
			Timeout:   cfg.Timeout,
			// Never follow a redirect: the credential is for the configured
			// endpoint only. The 3xx is handed back as the result.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

var _ credentials.Upstream = (*Upstream)(nil)

// ErrResponseTooLarge reports a response over the configured cap.
var ErrResponseTooLarge = errors.New("httpupstream: response exceeded the size limit")

// Call performs the authorized action. cred is the brokered credential; it is
// placed in the configured header and nowhere else, and never appears in an
// error.
func (u *Upstream) Call(ctx context.Context, ac actioncontract.ActionContract, cred string) (credentials.Result, error) {
	if cred == "" {
		return credentials.Result{}, errors.New("httpupstream: no brokered credential")
	}
	if strings.ContainsAny(cred, "\r\n") {
		return credentials.Result{}, errors.New("httpupstream: brokered credential contains a line break")
	}
	body, err := ac.Parameters.Canonical()
	if err != nil {
		return credentials.Result{}, fmt.Errorf("httpupstream: cannot encode parameters: %w", err)
	}
	target := strings.ReplaceAll(u.cfg.URL, OperationPlaceholder, url.PathEscape(ac.Operation))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return credentials.Result{}, errors.New("httpupstream: cannot build request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "runtimex-upstream/1")
	req.Header.Set("Idempotency-Key", string(ac.ID))
	req.Header.Set("X-RuntimeX-Contract", string(ac.ID))
	req.Header.Set(u.cfg.AuthHeader, u.cfg.AuthPrefix+cred)

	resp, err := u.client.Do(req)
	if err != nil {
		// url.Error carries the URL, which holds no credential (userinfo is
		// refused at configuration), so the message is safe to surface.
		return credentials.Result{}, fmt.Errorf("httpupstream: call failed: %w", err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, u.cfg.MaxResponseBytes+1))
	if err != nil {
		return credentials.Result{}, fmt.Errorf("httpupstream: cannot read response: %w", err)
	}
	if int64(len(data)) > u.cfg.MaxResponseBytes {
		return credentials.Result{}, ErrResponseTooLarge
	}
	return credentials.Result{Status: resp.StatusCode, Body: data}, nil
}
