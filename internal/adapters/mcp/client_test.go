package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// pagingServer is a Streamable-HTTP MCP server that requires its session id
// and protocol version once initialized, optionally an Authorization header,
// and serves tools/list in two pages — the first as JSON, the second as SSE.
type pagingServer struct {
	auth    string // required Authorization value, if any
	loop    bool   // return the same cursor forever
	mu      sync.Mutex
	called  []string
	deleted bool
}

func (s *pagingServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.auth != "" && r.Header.Get("Authorization") != s.auth {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.Method == http.MethodDelete {
		s.mu.Lock()
		s.deleted = r.Header.Get("Mcp-Session-Id") == "sess-9"
		s.mu.Unlock()
		return
	}
	var m message
	_ = json.NewDecoder(r.Body).Decode(&m)
	s.mu.Lock()
	s.called = append(s.called, m.Method)
	s.mu.Unlock()
	if m.Method != "initialize" && (r.Header.Get("Mcp-Session-Id") != "sess-9" || r.Header.Get("Mcp-Protocol-Version") != "2025-06-18") {
		http.Error(w, "missing session", http.StatusBadRequest)
		return
	}
	write := func(result any) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": result})
	}
	switch m.Method {
	case "initialize":
		w.Header().Set("Mcp-Session-Id", "sess-9")
		write(map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}})
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case "tools/list":
		if paramString(m.Params, "cursor") == "" || s.loop {
			write(map[string]any{"tools": []Tool{transferTool}, "nextCursor": "p2"})
			return
		}
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": map[string]any{"tools": []Tool{balanceTool}}})
		w.Header().Set("Content-Type", "text/event-stream")
		// A notification first, then the response split over two data lines.
		_, _ = io.WriteString(w, ": ping\n\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{}}\n\n")
		half := strings.Index(string(b), `,"result"`) + 1
		_, _ = io.WriteString(w, "id: 3\ndata: "+string(b[:half])+"\ndata: "+string(b[half:])+"\n\n")
	default:
		http.Error(w, "unknown", http.StatusBadRequest)
	}
}

func TestHTTPClientListsAllPages(t *testing.T) {
	srv := &pagingServer{auth: "Bearer mcp-test-token"}
	up := httptest.NewServer(srv)
	defer up.Close()
	c, err := NewHTTPClient(up.URL+"/mcp", "Bearer mcp-test-token", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	tools, err := ListTools(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 2 || tools[0].Name != "balance" || tools[1].Name != "transfer" {
		t.Fatalf("tools %+v", tools)
	}
	// The digest of a listed tool matches one pinned from the same definition.
	want, _ := Digest(transferTool)
	if got, _ := Digest(tools[1]); got != want {
		t.Error("a tool listed over HTTP digests differently from its definition")
	}
	c.Close(context.Background())
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if !srv.deleted {
		t.Error("the MCP session was not closed")
	}
	if strings.Join(srv.called, ",") != "initialize,notifications/initialized,tools/list,tools/list" {
		t.Errorf("calls %v", srv.called)
	}
}

func TestHTTPClientReportsMissingCredential(t *testing.T) {
	up := httptest.NewServer(&pagingServer{auth: "Bearer x"})
	defer up.Close()
	c, _ := NewHTTPClient(up.URL, "", true, nil)
	_, err := ListTools(context.Background(), c)
	if err == nil || !strings.Contains(err.Error(), "RUNTIMEX_MCP_AUTH") {
		t.Fatalf("err = %v, want a hint to set RUNTIMEX_MCP_AUTH", err)
	}
}

func TestHTTPClientStopsOnCursorLoop(t *testing.T) {
	up := httptest.NewServer(&pagingServer{loop: true})
	defer up.Close()
	c, _ := NewHTTPClient(up.URL, "", true, nil)
	if _, err := ListTools(context.Background(), c); err == nil || !strings.Contains(err.Error(), "loops") {
		t.Fatalf("err = %v, want a paging-loop error", err)
	}
}

// The listing client goes to the configured server only.
func TestHTTPClientDoesNotFollowRedirects(t *testing.T) {
	elsewhere := httptest.NewServer(&pagingServer{})
	defer elsewhere.Close()
	up := httptest.NewServer(http.RedirectHandler(elsewhere.URL, http.StatusTemporaryRedirect))
	defer up.Close()
	c, _ := NewHTTPClient(up.URL, "Bearer secret", true, nil)
	if _, err := ListTools(context.Background(), c); err == nil {
		t.Fatal("a redirect was followed")
	}
}

func TestHTTPClientValidatesEndpoint(t *testing.T) {
	for _, u := range []string{"http://example.com/mcp", "ftp://x/mcp", "https://user:pw@x/mcp", "/mcp"} {
		if _, err := NewHTTPClient(u, "", true, nil); err == nil {
			t.Errorf("%s accepted", u)
		}
	}
	if _, err := NewHTTPClient("http://127.0.0.1:1/mcp", "", false, nil); err == nil {
		t.Error("plain http accepted without the development opt-in")
	}
}

func TestStdioClientListsTools(t *testing.T) {
	srv := &fakeServer{tools: []Tool{transferTool, balanceTool}}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	go func() { srv.serve(inR, outW); _ = outW.Close() }()
	defer inW.Close()
	tools, err := ListTools(context.Background(), &StdioClient{In: inW, Out: bufio.NewReader(outR)})
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 2 || tools[0].Name != "balance" {
		t.Fatalf("tools %+v", tools)
	}
}
