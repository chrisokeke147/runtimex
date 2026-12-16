package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// HTTPProxy mediates MCP's Streamable HTTP transport: the client talks HTTP to
// RuntimeX, RuntimeX talks HTTP to the upstream MCP server, and every message
// passes through the same mediation as the stdio transport.
//
// Server responses may be a JSON body or a Server-Sent Events stream; both are
// mediated message by message, so tool lists are filtered and results screened
// inside a stream too. State (verified tools, in-flight requests) is kept per
// Mcp-Session-Id, so one session's verified tool list never approves calls in
// another.
//
// The client's own Authorization header is passed to the upstream MCP server
// unchanged: authenticating to the MCP server remains the client's business.
type HTTPProxy struct {
	core     *Proxy
	upstream string
	client   *http.Client

	mu       sync.Mutex
	sessions map[string]*sessionEntry
	max      int
	idle     time.Duration
	now      func() time.Time
}

type sessionEntry struct {
	st   *session
	used time.Time
}

// HTTPOptions configures an HTTPProxy.
type HTTPOptions struct {
	// AllowInsecureHTTP permits an http:// upstream on a loopback host.
	AllowInsecureHTTP bool
	Transport         http.RoundTripper
	MaxSessions       int           // default 10,000
	IdleTimeout       time.Duration // default 1h
}

// NewHTTPProxy builds an HTTP proxy in front of the upstream MCP endpoint.
func NewHTTPProxy(core *Proxy, upstream string, o HTTPOptions) (*HTTPProxy, error) {
	if err := ValidateUpstream(upstream, o.AllowInsecureHTTP); err != nil {
		return nil, err
	}
	rt := o.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	if o.MaxSessions <= 0 {
		o.MaxSessions = 10_000
	}
	if o.IdleTimeout <= 0 {
		o.IdleTimeout = time.Hour
	}
	return &HTTPProxy{
		core:     core,
		upstream: upstream,
		client: &http.Client{
			Transport: rt,
			// A request the client made to this proxy goes to the configured
			// server only.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		sessions: map[string]*sessionEntry{},
		max:      o.MaxSessions,
		idle:     o.IdleTimeout,
		now:      time.Now,
	}, nil
}

// ValidateUpstream checks a remote MCP server's endpoint: an absolute https URL
// with no embedded credentials, or plain http to a loopback host when
// allowInsecure is set (development only).
func ValidateUpstream(upstream string, allowInsecure bool) error {
	u, err := url.Parse(upstream)
	if err != nil || u.Host == "" {
		return errors.New("mcp: the upstream must be an absolute URL")
	}
	if u.User != nil {
		return errors.New("mcp: the upstream URL must not carry credentials")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if !allowInsecure || !loopbackHost(u.Hostname()) {
			return errors.New("mcp: the upstream must be https (plain http only for a loopback host in development)")
		}
		return nil
	default:
		return errors.New("mcp: the upstream must be https")
	}
}

func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Headers relayed between client and server.
var (
	requestHeaders  = []string{"Content-Type", "Accept", "Mcp-Session-Id", "Mcp-Protocol-Version", "Authorization", "Last-Event-Id"}
	responseHeaders = []string{"Content-Type", "Mcp-Session-Id", "Mcp-Protocol-Version", "Www-Authenticate", "Cache-Control"}
)

// state returns the mediation state for an MCP session, creating it on first
// use and evicting idle or excess sessions.
func (h *HTTPProxy) state(id string) *session {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	if e, ok := h.sessions[id]; ok {
		e.used = now
		return e.st
	}
	for k, e := range h.sessions {
		if now.Sub(e.used) > h.idle {
			delete(h.sessions, k)
		}
	}
	for len(h.sessions) >= h.max {
		var oldest string
		var t time.Time
		for k, e := range h.sessions {
			if oldest == "" || e.used.Before(t) {
				oldest, t = k, e.used
			}
		}
		delete(h.sessions, oldest)
	}
	rtxSession := h.core.Session
	if id != "" {
		rtxSession = "mcp-http:" + id
	}
	st := newSession(rtxSession)
	h.sessions[id] = &sessionEntry{st: st, used: now}
	return st
}

func (h *HTTPProxy) drop(id string) {
	h.mu.Lock()
	delete(h.sessions, id)
	h.mu.Unlock()
}

// originAllowed implements the MCP transport's DNS-rebinding defence: a request
// carrying an Origin must come from a loopback origin. Non-browser clients send
// no Origin and are unaffected.
func originAllowed(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return true
	}
	u, err := url.Parse(o)
	return err == nil && loopbackHost(u.Hostname())
}

// ServeHTTP implements the proxy endpoint.
func (h *HTTPProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Every response is a protocol payload (JSON or SSE), never a page: forbid
	// browsers from sniffing any of it as HTML.
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !originAllowed(r) {
		http.Error(w, "origin not allowed", http.StatusForbidden)
		return
	}
	sid := r.Header.Get("Mcp-Session-Id")
	switch r.Method {
	case http.MethodPost:
		h.post(w, r, sid)
	case http.MethodGet:
		h.relay(w, r, sid, nil)
	case http.MethodDelete:
		h.relay(w, r, sid, nil)
		h.drop(sid)
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *HTTPProxy) post(w http.ResponseWriter, r *http.Request, sid string) {
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxMessageBytes+1))
	if err != nil {
		http.Error(w, "cannot read request", http.StatusBadRequest)
		return
	}
	if len(body) > MaxMessageBytes {
		http.Error(w, "message too large", http.StatusRequestEntityTooLarge)
		return
	}
	st := h.state(sid)

	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		// Batches were removed from MCP; RuntimeX refuses any batch it would
		// have to mediate rather than risk letting a call through unmediated.
		var batch []message
		if json.Unmarshal(trimmed, &batch) != nil {
			http.Error(w, "malformed batch", http.StatusBadRequest)
			return
		}
		for _, m := range batch {
			if mediated(m.Method) {
				writeRPCError(w, nil, -32600, "RuntimeX: batched tools, resources and prompts requests are not accepted; send them individually")
				return
			}
		}
		h.relay(w, r, sid, body)
		return
	}

	forward, reply := h.core.fromClient(r.Context(), st, trimmed)
	if reply != nil {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(reply) // #nosec G705 -- proxy-generated JSON-RPC, application/json + nosniff
		return
	}
	h.relay(w, r, sid, forward)
}

// relay forwards a request upstream and mediates the response, whether it is a
// JSON body or an SSE stream.
func (h *HTTPProxy) relay(w http.ResponseWriter, r *http.Request, sid string, body []byte) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	// The method is re-derived from a fixed set rather than copied from the
	// client, and the destination is the operator-configured upstream: a client
	// controls the payload, never where it goes.
	method := http.MethodPost
	switch r.Method {
	case http.MethodGet:
		method = http.MethodGet
	case http.MethodDelete:
		method = http.MethodDelete
	}
	req, err := http.NewRequestWithContext(r.Context(), method, h.upstream, rd)
	if err != nil {
		http.Error(w, "bad upstream request", http.StatusBadGateway)
		return
	}
	for _, k := range requestHeaders {
		if v := r.Header.Get(k); v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := h.client.Do(req) // #nosec G704 -- destination is the fixed, validated upstream; redirects are refused
	if err != nil {
		h.core.logf("upstream unreachable: %v", err)
		http.Error(w, "upstream MCP server unreachable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// A session id assigned by the server keys this session's state from now on.
	st := h.state(sid)
	if newID := resp.Header.Get("Mcp-Session-Id"); newID != "" && newID != sid {
		st = h.adopt(newID)
	}

	for _, k := range responseHeaders {
		if v := resp.Header.Get(k); v != "" {
			w.Header().Set(k, v)
		}
	}
	ct := resp.Header.Get("Content-Type")
	switch {
	case strings.HasPrefix(ct, "text/event-stream"):
		w.WriteHeader(resp.StatusCode)
		h.relaySSE(r.Context(), st, resp.Body, w)
	case strings.HasPrefix(ct, "application/json"):
		data, err := io.ReadAll(io.LimitReader(resp.Body, MaxMessageBytes+1))
		if err != nil || len(data) > MaxMessageBytes {
			http.Error(w, "upstream response too large or unreadable", http.StatusBadGateway)
			return
		}
		out := h.mediateServerJSON(r.Context(), st, data)
		w.Header().Del("Content-Length")
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(out) // #nosec G705 -- mediated JSON-RPC from the upstream, application/json + nosniff
	default:
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, io.LimitReader(resp.Body, MaxMessageBytes))
	}
}

// adopt starts state for a session id the server has just assigned (in the
// initialize exchange). It creates a fresh session rather than renaming the
// pre-initialize one, which a concurrent request could be reading; nothing is
// verified before initialize, so nothing is lost.
func (h *HTTPProxy) adopt(newID string) *session {
	h.mu.Lock()
	defer h.mu.Unlock()
	if e, ok := h.sessions[newID]; ok {
		return e.st
	}
	st := newSession("mcp-http:" + newID)
	h.sessions[newID] = &sessionEntry{st: st, used: h.now()}
	return st
}

// mediateServerJSON mediates a JSON response body: one message or a batch.
func (h *HTTPProxy) mediateServerJSON(ctx context.Context, st *session, data []byte) []byte {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var batch []json.RawMessage
		if json.Unmarshal(trimmed, &batch) != nil {
			return data
		}
		for i, m := range batch {
			batch[i] = h.core.fromServer(ctx, st, m)
		}
		out, err := json.Marshal(batch)
		if err != nil {
			return data
		}
		return out
	}
	return h.core.fromServer(ctx, st, trimmed)
}

// relaySSE mediates a Server-Sent Events stream event by event, preserving ids
// (for resumption), event names and retry hints, and flushing each event.
func (h *HTTPProxy) relaySSE(ctx context.Context, st *session, src io.Reader, w http.ResponseWriter) {
	flusher, _ := w.(http.Flusher)
	r := bufio.NewReaderSize(src, 64<<10)
	var id, event, retry string
	var data []string
	size := 0
	flush := func() {
		if len(data) == 0 && id == "" && event == "" && retry == "" {
			return
		}
		var b strings.Builder
		if id != "" {
			b.WriteString("id: " + id + "\n")
		}
		if event != "" {
			b.WriteString("event: " + event + "\n")
		}
		if retry != "" {
			b.WriteString("retry: " + retry + "\n")
		}
		if len(data) > 0 {
			payload := h.core.fromServer(ctx, st, []byte(strings.Join(data, "\n")))
			for _, line := range strings.Split(string(payload), "\n") {
				b.WriteString("data: " + line + "\n")
			}
		}
		b.WriteString("\n")
		_, _ = io.WriteString(w, b.String())
		if flusher != nil {
			flusher.Flush()
		}
		id, event, retry, data, size = "", "", "", nil, 0
	}
	for {
		line, err := r.ReadString('\n')
		if len(line) > 0 {
			line = strings.TrimRight(line, "\r\n")
			switch {
			case line == "":
				flush()
			case strings.HasPrefix(line, ":"):
				_, _ = io.WriteString(w, line+"\n") // comment / keep-alive
				if flusher != nil {
					flusher.Flush()
				}
			default:
				field, value, _ := strings.Cut(line, ":")
				value = strings.TrimPrefix(value, " ")
				switch field {
				case "data":
					size += len(value)
					if size > MaxMessageBytes {
						h.core.logf("SSE event exceeded the size limit; stream closed")
						return
					}
					data = append(data, value)
				case "id":
					id = value
				case "event":
					event = value
				case "retry":
					retry = value
				}
			}
		}
		if err != nil {
			flush()
			return
		}
	}
}

func writeRPCError(w http.ResponseWriter, id json.RawMessage, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0", "id": id,
		"error": map[string]any{"code": code, "message": msg},
	})
}

// mediated reports whether the proxy inspects requests of this method (or
// their responses), so it must never see them inside a batch.
func mediated(method string) bool {
	for _, prefix := range []string{"tools/", "resources/", "prompts/"} {
		if strings.HasPrefix(method, prefix) {
			return true
		}
	}
	return false
}
