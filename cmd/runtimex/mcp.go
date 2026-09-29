package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/runtimex/runtimex/internal/adapters/mcp"
	"github.com/runtimex/runtimex/internal/enforcement/inspect"
)

// cmdMCP runs RuntimeX as a Model Context Protocol proxy in front of an MCP
// server, or pins a server's reviewed tool definitions.
//
//	runtimex mcp pin  -pins pins.json -server NAME [-manifest-out tool.json] -- <server command...>
//	runtimex mcp run  -pins pins.json -tool NAME [-url URL] [-subject ID] -- <server command...>
//
// Point your MCP client (e.g. Claude Desktop) at `runtimex mcp run ... -- <your
// server>` instead of the server itself. Stdout carries the protocol and nothing
// else; diagnostics go to stderr.
func cmdMCP(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	// Diagnostics reach stderr from several goroutines at once (the proxy, and
	// the copier relaying the server's own stderr), so writes are serialised.
	stderr = &lockedWriter{w: stderr}
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, mcpUsage)
		return errors.New("mcp: expected pin or run")
	}
	switch args[0] {
	case "pin":
		return mcpPin(args[1:], stdout, stderr)
	case "run":
		return mcpRun(args[1:], stdin, stdout, stderr)
	case "http":
		return mcpHTTP(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		_, _ = io.WriteString(stdout, mcpUsage)
		return nil
	default:
		_, _ = io.WriteString(stderr, mcpUsage)
		return fmt.Errorf("mcp: unknown subcommand %q", args[0])
	}
}

const mcpUsage = `Put RuntimeX between an MCP client and an MCP server.

  runtimex mcp pin -pins pins.json -server NAME [-only a,b] [-manifest-out tool.json] -- <server command...>
      Launch the server, list its tools, print each with its digest, and pin them.
      Review the output: pinning approves exactly these definitions.

  runtimex mcp run -pins pins.json -tool NAME [-url URL] [-subject ID] [-trusted-context] -- <server command...>
      Proxy a session. Configure your MCP client to launch this instead of the server.
      The data-plane API key is read from RUNTIMEX_KEY.

  runtimex mcp http -listen 127.0.0.1:9001 -upstream https://host/mcp -pins pins.json -tool NAME [-url URL] [-subject ID]
      Proxy a remote (Streamable HTTP) MCP server. Point your MCP client at the listen
      address instead of the server. Loopback only.
`

// splitCommand separates flags from the server command after "--".
func splitCommand(args []string) ([]string, []string, error) {
	for i, a := range args {
		if a == "--" {
			if i == len(args)-1 {
				return nil, nil, errors.New("mcp: no server command after --")
			}
			return args[:i], args[i+1:], nil
		}
	}
	return nil, nil, errors.New("mcp: give the server command after --, e.g. -- npx my-mcp-server")
}

func startServer(ctx context.Context, command []string, stderr io.Writer) (*exec.Cmd, io.WriteCloser, io.ReadCloser, error) {
	// The server command is the operator's own configuration, launched exactly
	// as the MCP client would have launched it directly; no agent input reaches
	// it.
	cmd := exec.CommandContext(ctx, command[0], command[1:]...) // #nosec G204 G702 -- operator-configured server command
	cmd.Stderr = stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, nil, nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, nil, fmt.Errorf("mcp: cannot start server: %w", err)
	}
	return cmd, in, out, nil
}

// ---- run ------------------------------------------------------------------------------

func mcpRun(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	flagArgs, command, err := splitCommand(args)
	if err != nil {
		return err
	}
	fs := newFlagSet("mcp run", stderr)
	pinsPath := fs.String("pins", "", "pin file from `runtimex mcp pin` (required)")
	toolName := fs.String("tool", "", "RuntimeX tool this MCP server is registered as (required)")
	url := fs.String("url", "http://127.0.0.1:8080", "RuntimeX gateway URL")
	subject := fs.String("subject", os.Getenv("RUNTIMEX_SUBJECT"), "subject the agent acts for (default $RUNTIMEX_SUBJECT)")
	trusted := fs.Bool("trusted-context", false, "do not mark the agent's context as untrusted input (not recommended)")
	sessionID := fs.String("session", "", "RuntimeX session for this MCP session (default: random per process)")
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if *sessionID == "" {
		*sessionID = randomSession()
	}
	if err := requireFlags("pins", *pinsPath, "tool", *toolName); err != nil {
		return err
	}
	key := os.Getenv("RUNTIMEX_KEY")
	if key == "" {
		return errors.New("mcp: set RUNTIMEX_KEY to a data-plane API key")
	}
	pins, err := mcp.LoadPins(*pinsPath)
	if err != nil {
		return err
	}
	if len(pins.Tools) == 0 {
		fmt.Fprintln(stderr, "runtimex mcp: the pin file approves no tools; every tool will be hidden")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	cmd, serverIn, serverOut, err := startServer(ctx, command, stderr)
	if err != nil {
		return err
	}

	proxy := &mcp.Proxy{
		Tool: *toolName,
		Pins: pins,
		Decider: mcp.HTTPDecider{
			BaseURL: *url, Key: key, Subject: *subject,
			Server: pins.Server, UntrustedContext: !*trusted,
		},
		Screen:  inspect.New().ScanText,
		Log:     stderr,
		Session: *sessionID,
	}
	runErr := proxy.Run(ctx, stdin, stdout, serverIn, serverOut)
	waitErr := cmd.Wait()
	if runErr != nil {
		return runErr
	}
	if waitErr != nil && ctx.Err() == nil {
		var exit *exec.ExitError
		if !errors.As(waitErr, &exit) {
			return waitErr
		}
	}
	return nil
}

// ---- pin ------------------------------------------------------------------------------

func mcpPin(args []string, stdout, stderr io.Writer) error {
	flagArgs, command, err := splitCommand(args)
	if err != nil {
		return err
	}
	fs := newFlagSet("mcp pin", stderr)
	pinsPath := fs.String("pins", "", "pin file to write (required)")
	server := fs.String("server", "", "a name for this MCP server (required)")
	only := fs.String("only", "", "comma-separated tools to pin (default: all listed)")
	manifestOut := fs.String("manifest-out", "", "also write a draft RuntimeX tool manifest for `admin tool register`")
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if err := requireFlags("pins", *pinsPath, "server", *server); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd, serverIn, serverOut, err := startServer(ctx, command, stderr)
	if err != nil {
		return err
	}
	defer func() {
		_ = serverIn.Close()
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	}()

	tools, err := listTools(serverIn, bufio.NewReader(serverOut))
	if err != nil {
		return err
	}

	want := map[string]bool{}
	for _, n := range strings.Split(*only, ",") {
		if n = strings.TrimSpace(n); n != "" {
			want[n] = true
		}
	}
	pins := mcp.Pins{Server: *server, Tools: map[string]string{}}
	var pinned []mcp.Tool
	fmt.Fprintf(stdout, "%-24s %-18s %s\n", "TOOL", "DIGEST", "DESCRIPTION")
	for _, t := range tools {
		d, err := mcp.Digest(t)
		if err != nil {
			fmt.Fprintf(stdout, "%-24s %-18s skipped: %v\n", t.Name, "-", err)
			continue
		}
		if len(want) > 0 && !want[t.Name] {
			fmt.Fprintf(stdout, "%-24s %-18s (not pinned)\n", t.Name, d[:16])
			continue
		}
		pins.Tools[t.Name] = d
		pinned = append(pinned, t)
		fmt.Fprintf(stdout, "%-24s %-18s %s\n", t.Name, d[:16], oneLine(t.Description, 60))
	}
	for n := range want {
		if _, ok := pins.Tools[n]; !ok {
			return fmt.Errorf("mcp: -only names %q, which the server did not list", n)
		}
	}
	if err := pins.Save(*pinsPath); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "\npinned %d tool(s) to %s. Review the descriptions above: they are what the model will read.\n", len(pins.Tools), *pinsPath)

	if *manifestOut != "" {
		if err := writeDraftManifest(*manifestOut, *server, pinned); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "wrote a draft RuntimeX manifest to %s — every operation defaults to high/irreversible; lower only what you have reviewed.\n", *manifestOut)
	}
	return nil
}

// listTools performs the MCP handshake and collects every page of tools/list.
func listTools(in io.Writer, out *bufio.Reader) ([]mcp.Tool, error) {
	send := func(v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		_, err = in.Write(append(b, '\n'))
		return err
	}
	await := func(id int) (json.RawMessage, error) {
		for {
			line, err := out.ReadBytes('\n')
			if err != nil {
				return nil, fmt.Errorf("mcp: server closed the connection: %w", err)
			}
			var m struct {
				ID     json.RawMessage `json:"id"`
				Result json.RawMessage `json:"result"`
				Error  json.RawMessage `json:"error"`
			}
			if json.Unmarshal(line, &m) != nil || string(m.ID) != fmt.Sprint(id) {
				continue // notifications, logs, other traffic
			}
			if len(m.Error) > 0 {
				return nil, fmt.Errorf("mcp: server error: %s", m.Error)
			}
			return m.Result, nil
		}
	}

	if err := send(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{
		"protocolVersion": "2025-06-18", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "runtimex-pin", "version": "1"},
	}}); err != nil {
		return nil, err
	}
	if _, err := await(1); err != nil {
		return nil, err
	}
	if err := send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); err != nil {
		return nil, err
	}

	var tools []mcp.Tool
	cursor := ""
	for id := 2; id < 1000; id++ {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		if err := send(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/list", "params": params}); err != nil {
			return nil, err
		}
		res, err := await(id)
		if err != nil {
			return nil, err
		}
		var page struct {
			Tools      []mcp.Tool `json:"tools"`
			NextCursor string     `json:"nextCursor"`
		}
		if err := json.Unmarshal(res, &page); err != nil {
			return nil, fmt.Errorf("mcp: unreadable tools/list result: %w", err)
		}
		tools = append(tools, page.Tools...)
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i].Name < tools[j].Name })
	return tools, nil
}

func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		return s[:n-1] + "…"
	}
	return s
}

// writeDraftManifest writes an `admin tool register` manifest in which each MCP
// tool is an operation. Every operation starts high/irreversible: the safe
// default is to over-gate, and lowering is a deliberate reviewed act.
func writeDraftManifest(path, server string, tools []mcp.Tool) error {
	ops := make([]operationFile, 0, len(tools))
	for _, t := range tools {
		ops = append(ops, operationFile{
			Name:          t.Name,
			Description:   oneLine(t.Description, 200),
			Sensitivity:   "high",
			Reversibility: "irreversible",
			ParamSchema:   t.InputSchema,
		})
	}
	b, err := json.MarshalIndent(toolFile{
		ID:          "tl_" + server,
		Name:        server,
		Source:      "mcp://" + server,
		Description: "MCP server " + server + " (draft generated by runtimex mcp pin; review before registering)",
		Operations:  ops,
	}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Clean(path), append(b, '\n'), 0o600)
}

// lockedWriter serialises writes from concurrent goroutines.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// randomSession names a RuntimeX session for one MCP proxy process, so taint
// from one agent run never carries into another.
func randomSession() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "mcp-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return "mcp-" + hex.EncodeToString(b)
}

// ---- http -----------------------------------------------------------------------------

func mcpHTTP(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("mcp http", stderr)
	listen := fs.String("listen", "127.0.0.1:9001", "address MCP clients connect to (loopback only)")
	upstream := fs.String("upstream", "", "the MCP server's Streamable HTTP endpoint, e.g. https://mcp.example.com/mcp (required)")
	pinsPath := fs.String("pins", "", "pin file from `runtimex mcp pin` (required)")
	toolName := fs.String("tool", "", "RuntimeX tool this MCP server is registered as (required)")
	url := fs.String("url", "http://127.0.0.1:8080", "RuntimeX gateway URL")
	subject := fs.String("subject", os.Getenv("RUNTIMEX_SUBJECT"), "subject the agent acts for (default $RUNTIMEX_SUBJECT)")
	trusted := fs.Bool("trusted-context", false, "do not mark the agent's context as untrusted input (not recommended)")
	insecure := fs.Bool("allow-insecure-upstream", false, "permit an http:// upstream on a loopback host, for development only")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireFlags("upstream", *upstream, "pins", *pinsPath, "tool", *toolName); err != nil {
		return err
	}
	// Whoever can reach this endpoint gets decisions made under your agent's
	// RuntimeX key, so it is never exposed beyond this host.
	if !loopbackAddr(*listen) {
		return fmt.Errorf("mcp: refusing to listen on %s: the proxy acts with your RuntimeX key and serves loopback only", *listen)
	}
	key := os.Getenv("RUNTIMEX_KEY")
	if key == "" {
		return errors.New("mcp: set RUNTIMEX_KEY to a data-plane API key")
	}
	pins, err := mcp.LoadPins(*pinsPath)
	if err != nil {
		return err
	}
	core := &mcp.Proxy{
		Tool: *toolName,
		Pins: pins,
		Decider: mcp.HTTPDecider{
			BaseURL: *url, Key: key, Subject: *subject,
			Server: pins.Server, UntrustedContext: !*trusted,
		},
		Screen:  inspect.New().ScanText,
		Log:     stderr,
		Session: randomSession(),
	}
	hp, err := mcp.NewHTTPProxy(core, *upstream, mcp.HTTPOptions{AllowInsecureHTTP: *insecure})
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              *listen,
		Handler:           hp,
		ReadHeaderTimeout: 10 * time.Second,
		// No write timeout: responses may be long-lived SSE streams.
	}
	fmt.Fprintf(stdout, "RuntimeX MCP proxy on http://%s -> %s (%d pinned tool(s))\n", *listen, *upstream, len(pins.Tools))

	errCh := make(chan error, 1)
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	select {
	case err := <-errCh:
		return err
	case <-stop:
		return srv.Close()
	}
}
