package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

// The listing client is what `runtimex mcp pin` uses to read a server's tool
// definitions for review. It speaks just enough MCP to do that: initialize,
// notifications/initialized, and every page of tools/list. It is a client of
// the MCP server only; it never talks to RuntimeX and never calls a tool.

// protocolVersion is the MCP revision the listing client asks for.
const protocolVersion = "2025-06-18"

// RPC carries JSON-RPC requests and notifications to an MCP server.
type RPC interface {
	// Call sends a request and returns its result.
	Call(ctx context.Context, method string, params any) (json.RawMessage, error)
	// Notify sends a notification.
	Notify(ctx context.Context, method string) error
}

// ListTools performs the MCP handshake and returns every tool the server
// lists, across all pages, sorted by name.
func ListTools(ctx context.Context, rpc RPC) ([]Tool, error) {
	if _, err := rpc.Call(ctx, "initialize", map[string]any{
		"protocolVersion": protocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "runtimex-pin", "version": "1"},
	}); err != nil {
		return nil, err
	}
	if err := rpc.Notify(ctx, "notifications/initialized"); err != nil {
		return nil, err
	}
	var tools []Tool
	cursor := ""
	seen := map[string]bool{}
	for page := 0; ; page++ {
		if page >= 1000 {
			return nil, errors.New("mcp: tools/list did not finish after 1000 pages")
		}
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		res, err := rpc.Call(ctx, "tools/list", params)
		if err != nil {
			return nil, err
		}
		var p struct {
			Tools      []Tool `json:"tools"`
			NextCursor string `json:"nextCursor"`
		}
		if err := json.Unmarshal(res, &p); err != nil {
			return nil, fmt.Errorf("mcp: unreadable tools/list result: %w", err)
		}
		tools = append(tools, p.Tools...)
		if p.NextCursor == "" {
			break
		}
		if seen[p.NextCursor] {
			return nil, errors.New("mcp: tools/list cursor repeated; the server's paging loops")
		}
		seen[p.NextCursor] = true
		cursor = p.NextCursor
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i].Name < tools[j].Name })
	return tools, nil
}

// rpcResponse is the part of a JSON-RPC message the client reads.
type rpcResponse struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
}

func (r rpcResponse) value() (json.RawMessage, error) {
	if len(r.Error) > 0 && string(r.Error) != "null" {
		return nil, fmt.Errorf("mcp: server error: %s", r.Error)
	}
	return r.Result, nil
}

// ---- stdio ---------------------------------------------------------------------------

// StdioClient speaks MCP over a server process's stdin and stdout.
type StdioClient struct {
	In  io.Writer
	Out *bufio.Reader
	id  int
}

func (c *StdioClient) send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = c.In.Write(append(b, '\n'))
	return err
}

// Call implements RPC.
func (c *StdioClient) Call(_ context.Context, method string, params any) (json.RawMessage, error) {
	c.id++
	id := strconv.Itoa(c.id)
	if err := c.send(map[string]any{"jsonrpc": "2.0", "id": c.id, "method": method, "params": params}); err != nil {
		return nil, err
	}
	for {
		line, err := readLine(c.Out)
		if err != nil {
			return nil, fmt.Errorf("mcp: server closed the connection: %w", err)
		}
		var m rpcResponse
		if json.Unmarshal(line, &m) != nil || string(bytes.TrimSpace(m.ID)) != id {
			continue // notifications, logs, other traffic
		}
		return m.value()
	}
}

// Notify implements RPC.
func (c *StdioClient) Notify(_ context.Context, method string) error {
	return c.send(map[string]any{"jsonrpc": "2.0", "method": method})
}

// ---- Streamable HTTP -------------------------------------------------------------------

// HTTPClient speaks MCP's Streamable HTTP transport to a remote server.
type HTTPClient struct {
	URL string
	// Authorization, if set, is sent as the Authorization header: the
	// credential for the MCP server itself, never a RuntimeX key.
	Authorization string
	Client        *http.Client

	id      int
	session string // Mcp-Session-Id assigned by the server
	version string // negotiated protocol version
}

// NewHTTPClient validates the endpoint (see ValidateUpstream) and returns a
// client that does not follow redirects.
func NewHTTPClient(endpoint, authorization string, allowInsecure bool, rt http.RoundTripper) (*HTTPClient, error) {
	if err := ValidateUpstream(endpoint, allowInsecure); err != nil {
		return nil, err
	}
	if rt == nil {
		rt = http.DefaultTransport
	}
	return &HTTPClient{
		URL:           endpoint,
		Authorization: authorization,
		Client: &http.Client{
			Transport:     rt,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (c *HTTPClient) post(ctx context.Context, body any) (*http.Response, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if c.session != "" {
		req.Header.Set("Mcp-Session-Id", c.session)
	}
	if c.version != "" {
		req.Header.Set("Mcp-Protocol-Version", c.version)
	}
	if c.Authorization != "" {
		req.Header.Set("Authorization", c.Authorization)
	}
	resp, err := c.Client.Do(req) // #nosec G704 -- operator-configured, validated MCP endpoint
	if err != nil {
		return nil, fmt.Errorf("mcp: cannot reach the server: %w", err)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		resp.Body.Close()
		return nil, fmt.Errorf("mcp: the server refused the request (HTTP %d); set RUNTIMEX_MCP_AUTH to its credential", resp.StatusCode)
	}
	if resp.StatusCode/100 != 2 {
		resp.Body.Close()
		return nil, fmt.Errorf("mcp: the server answered HTTP %d", resp.StatusCode)
	}
	return resp, nil
}

// Call implements RPC.
func (c *HTTPClient) Call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.id++
	id := strconv.Itoa(c.id)
	resp, err := c.post(ctx, map[string]any{"jsonrpc": "2.0", "id": c.id, "method": method, "params": params})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if method == "initialize" {
		c.session = resp.Header.Get("Mcp-Session-Id")
	}
	body := io.LimitReader(resp.Body, MaxMessageBytes+1)
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	var res rpcResponse
	switch ct {
	case "application/json":
		raw, err := io.ReadAll(body)
		if err != nil {
			return nil, err
		}
		if len(raw) > MaxMessageBytes {
			return nil, ErrMessageTooLarge
		}
		if err := json.Unmarshal(raw, &res); err != nil || string(bytes.TrimSpace(res.ID)) != id {
			return nil, fmt.Errorf("mcp: unexpected response to %s", method)
		}
	case "text/event-stream":
		res, err = awaitSSE(body, id)
		if err != nil {
			return nil, fmt.Errorf("mcp: %s: %w", method, err)
		}
	default:
		return nil, fmt.Errorf("mcp: unexpected content type %q in response to %s", ct, method)
	}
	out, err := res.value()
	if err != nil {
		return nil, err
	}
	if method == "initialize" {
		var init struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(out, &init)
		c.version = init.ProtocolVersion
	}
	return out, nil
}

// awaitSSE reads an event stream until the response with the given id.
func awaitSSE(r io.Reader, id string) (rpcResponse, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	var data []string
	size := 0
	for {
		line, err := br.ReadString('\n')
		line = strings.TrimRight(line, "\r\n")
		if line == "" && len(data) > 0 {
			var m rpcResponse
			if json.Unmarshal([]byte(strings.Join(data, "\n")), &m) == nil && string(bytes.TrimSpace(m.ID)) == id {
				return m, nil
			}
			data, size = nil, 0
		} else if v, ok := strings.CutPrefix(line, "data:"); ok {
			v = strings.TrimPrefix(v, " ")
			size += len(v)
			if size > MaxMessageBytes {
				return rpcResponse{}, ErrMessageTooLarge
			}
			data = append(data, v)
		}
		if err != nil {
			if len(data) > 0 {
				var m rpcResponse
				if json.Unmarshal([]byte(strings.Join(data, "\n")), &m) == nil && string(bytes.TrimSpace(m.ID)) == id {
					return m, nil
				}
			}
			return rpcResponse{}, errors.New("the stream ended without a response")
		}
	}
}

// Notify implements RPC.
func (c *HTTPClient) Notify(ctx context.Context, method string) error {
	resp, err := c.post(ctx, map[string]any{"jsonrpc": "2.0", "method": method})
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return resp.Body.Close()
}

// Close ends the MCP session on the server, if it assigned one. Best effort.
func (c *HTTPClient) Close(ctx context.Context) {
	if c.session == "" {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.URL, nil)
	if err != nil {
		return
	}
	req.Header.Set("Mcp-Session-Id", c.session)
	if c.Authorization != "" {
		req.Header.Set("Authorization", c.Authorization)
	}
	if resp, err := c.Client.Do(req); err == nil { // #nosec G704 -- operator-configured, validated MCP endpoint
		resp.Body.Close()
	}
}
