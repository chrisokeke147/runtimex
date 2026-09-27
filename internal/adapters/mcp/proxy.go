package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/runtimex/runtimex/internal/enforcement/obligations"
)

// MaxMessageBytes bounds one JSON-RPC message. MCP stdio messages are
// newline-delimited; a line longer than this terminates the session rather than
// growing memory without limit.
const MaxMessageBytes = 16 << 20

// ErrMessageTooLarge reports a message over MaxMessageBytes.
var ErrMessageTooLarge = errors.New("mcp: message exceeds the size limit")

// Proxy mediates one MCP session between a client and an upstream server.
type Proxy struct {
	// Tool is the RuntimeX tool name this MCP server is registered as; each MCP
	// tool is an operation of it.
	Tool    string
	Pins    Pins
	Decider Decider
	// Screen classifies text (inspect.Detector.ScanText). Nil disables result
	// screening.
	Screen func(string) []string
	// Log receives operational messages. It must never be the client's output
	// stream: on stdio that stream is the protocol.
	Log io.Writer

	mu       sync.Mutex
	approved map[string]bool   // tools verified against their pins
	pending  map[string]string // upstream request id -> method, for response handling
	outMu    sync.Mutex        // serializes writes to the client
}

type message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

func (p *Proxy) logf(format string, args ...any) {
	if p.Log != nil {
		fmt.Fprintf(p.Log, "runtimex mcp: "+format+"\n", args...)
	}
}

// Run proxies until the client closes its input or the upstream closes its
// output. upstreamIn is closed when the client finishes, so the server can exit.
func (p *Proxy) Run(ctx context.Context, clientIn io.Reader, clientOut io.Writer, upstreamIn io.WriteCloser, upstreamOut io.Reader) error {
	p.mu.Lock()
	p.approved = map[string]bool{}
	p.pending = map[string]string{}
	p.mu.Unlock()

	errc := make(chan error, 2)
	go func() {
		err := p.clientToUpstream(ctx, clientIn, clientOut, upstreamIn)
		_ = upstreamIn.Close()
		errc <- err
	}()
	go func() { errc <- p.upstreamToClient(upstreamOut, clientOut) }()

	// The session ends when the server's output ends (it has exited or closed
	// stdout); a client-side error ends it early.
	first := <-errc
	if first != nil {
		return first
	}
	return <-errc
}

// readLine reads one newline-delimited message with a size bound.
func readLine(r *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		buf = append(buf, chunk...)
		if len(buf) > MaxMessageBytes {
			return nil, ErrMessageTooLarge
		}
		if err == nil {
			return buf, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) && len(bytes.TrimSpace(buf)) > 0 {
			return buf, nil
		}
		return nil, err
	}
}

func (p *Proxy) writeClient(w io.Writer, line []byte) error {
	p.outMu.Lock()
	defer p.outMu.Unlock()
	if len(line) == 0 || line[len(line)-1] != '\n' {
		line = append(line, '\n')
	}
	_, err := w.Write(line)
	return err
}

func writeLine(w io.Writer, line []byte) error {
	if len(line) == 0 || line[len(line)-1] != '\n' {
		line = append(line, '\n')
	}
	_, err := w.Write(line)
	return err
}

func (p *Proxy) clientToUpstream(ctx context.Context, in io.Reader, clientOut io.Writer, up io.Writer) error {
	r := bufio.NewReaderSize(in, 64<<10)
	for {
		line, err := readLine(r)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var m message
		if json.Unmarshal(line, &m) != nil {
			// Not ours to interpret; the server will reject malformed JSON-RPC.
			if err := writeLine(up, line); err != nil {
				return err
			}
			continue
		}
		switch m.Method {
		case "tools/list":
			p.track(m.ID, m.Method)
		case "tools/call":
			forward, reply := p.authorize(ctx, m)
			if reply != nil {
				if err := p.writeClient(clientOut, reply); err != nil {
					return err
				}
				continue
			}
			p.track(m.ID, m.Method)
			line = forward
		}
		if err := writeLine(up, line); err != nil {
			return err
		}
	}
}

func (p *Proxy) track(id json.RawMessage, method string) {
	if len(id) == 0 {
		return
	}
	p.mu.Lock()
	p.pending[string(bytes.TrimSpace(id))] = method
	p.mu.Unlock()
}

func (p *Proxy) take(id json.RawMessage) string {
	if len(id) == 0 {
		return ""
	}
	key := string(bytes.TrimSpace(id))
	p.mu.Lock()
	defer p.mu.Unlock()
	m := p.pending[key]
	delete(p.pending, key)
	return m
}

type callParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

// authorize decides a tools/call. It returns either the (possibly rewritten)
// line to forward, or a reply to send the client instead of forwarding.
func (p *Proxy) authorize(ctx context.Context, m message) (forward []byte, reply []byte) {
	var cp callParams
	if err := json.Unmarshal(m.Params, &cp); err != nil || cp.Name == "" {
		return nil, toolError(m.ID, "RuntimeX: malformed tools/call request; not performed.")
	}

	p.mu.Lock()
	ok := p.approved[cp.Name]
	p.mu.Unlock()
	if !ok {
		p.logf("refused call to %q: not an approved tool (unpinned, changed, or not yet listed)", cp.Name)
		return nil, toolError(m.ID, fmt.Sprintf("RuntimeX: tool %q is not approved (unpinned, changed since review, or not yet verified); not performed.", cp.Name))
	}

	v, err := p.Decider.Decide(ctx, p.Tool, cp.Name, cp.Arguments)
	if err != nil {
		p.logf("refused call to %q: no decision (%v)", cp.Name, err)
		return nil, toolError(m.ID, "RuntimeX could not decide on this action, so it was not performed.")
	}
	if !v.Permits() {
		p.logf("refused call to %q: %s %s (decision %s)", cp.Name, v.Verdict, strings.Join(v.Reasons, ","), v.DecisionID)
		msg := fmt.Sprintf("RuntimeX denied this action (%s); it was not performed.", strings.Join(v.Reasons, ", "))
		if v.Verdict == "REQUIRE_APPROVAL" {
			msg = fmt.Sprintf("RuntimeX requires out-of-band approval for this action (via %s); it was not performed. Retry once it has been approved.", v.Channel)
		}
		return nil, toolError(m.ID, msg)
	}

	if len(v.Obligations) > 0 {
		args, err := obligations.Decode(cp.Arguments)
		if err == nil {
			err = obligations.Apply(args, v.Obligations)
		}
		if err != nil {
			p.logf("refused call to %q: obligation could not be applied (%v)", cp.Name, err)
			return nil, toolError(m.ID, "RuntimeX could not apply a required constraint to this action, so it was not performed.")
		}
		rewritten, err := json.Marshal(args)
		if err != nil {
			return nil, toolError(m.ID, "RuntimeX could not apply a required constraint to this action, so it was not performed.")
		}
		var params map[string]json.RawMessage
		if json.Unmarshal(m.Params, &params) != nil {
			return nil, toolError(m.ID, "RuntimeX: malformed tools/call request; not performed.")
		}
		params["arguments"] = rewritten
		m.Params, _ = json.Marshal(params)
		out, err := json.Marshal(m)
		if err != nil {
			return nil, toolError(m.ID, "RuntimeX: could not forward the constrained request; not performed.")
		}
		return out, nil
	}
	out, err := json.Marshal(m)
	if err != nil {
		return nil, toolError(m.ID, "RuntimeX: could not forward the request; not performed.")
	}
	return out, nil
}

// toolError is an MCP tool result flagged as an error: the model sees why the
// action did not happen, and the protocol stays healthy.
func toolError(id json.RawMessage, text string) []byte {
	out, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result": map[string]any{
			"content": []map[string]string{{"type": "text", "text": text}},
			"isError": true,
		},
	})
	return out
}

func (p *Proxy) upstreamToClient(up io.Reader, clientOut io.Writer) error {
	r := bufio.NewReaderSize(up, 64<<10)
	for {
		line, err := readLine(r)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var m message
		if json.Unmarshal(line, &m) == nil {
			switch {
			case m.Method == "notifications/tools/list_changed":
				// The server's tools changed: nothing is approved until they are
				// listed and verified again.
				p.mu.Lock()
				p.approved = map[string]bool{}
				p.mu.Unlock()
				p.logf("tool list changed; approvals revoked until re-verified")
			case m.Method == "" && len(m.ID) > 0:
				switch p.take(m.ID) {
				case "tools/list":
					line = p.filterToolList(m, line)
				case "tools/call":
					line = p.screenResult(m, line)
				}
			}
		}
		if err := p.writeClient(clientOut, line); err != nil {
			return err
		}
	}
}

// filterToolList removes every tool that does not match its pin, and records
// the ones that do as approved.
func (p *Proxy) filterToolList(m message, line []byte) []byte {
	if len(m.Result) == 0 {
		return line
	}
	var result map[string]json.RawMessage
	if json.Unmarshal(m.Result, &result) != nil {
		return line
	}
	var tools []json.RawMessage
	if json.Unmarshal(result["tools"], &tools) != nil {
		return line
	}
	kept := make([]json.RawMessage, 0, len(tools))
	p.mu.Lock()
	for _, raw := range tools {
		var t Tool
		if json.Unmarshal(raw, &t) != nil {
			continue
		}
		if ok, why := p.Pins.Approved(t); ok {
			p.approved[t.Name] = true
			kept = append(kept, raw)
		} else {
			delete(p.approved, t.Name)
			p.logf("hid tool %q: %s", t.Name, why)
		}
	}
	p.mu.Unlock()
	result["tools"], _ = json.Marshal(kept)
	m.Result, _ = json.Marshal(result)
	out, err := json.Marshal(m)
	if err != nil {
		return line
	}
	return out
}

// screenResult withholds a tool result that carries a secret or card number.
func (p *Proxy) screenResult(m message, line []byte) []byte {
	if p.Screen == nil || len(m.Result) == 0 {
		return line
	}
	classes := p.Screen(string(m.Result))
	withhold := false
	for _, c := range classes {
		if strings.HasPrefix(c, "secret.") || c == "pii.card" {
			withhold = true
		}
	}
	if !withhold {
		return line
	}
	p.logf("withheld a tool result containing %s", strings.Join(classes, ","))
	m.Result, _ = json.Marshal(map[string]any{
		"content": []map[string]string{{"type": "text", "text": "RuntimeX withheld this tool's result because it contained sensitive material (" +
			strings.Join(classes, ", ") + "). The action itself completed."}},
		"isError": false,
	})
	out, err := json.Marshal(m)
	if err != nil {
		return toolError(m.ID, "RuntimeX withheld this tool's result.")
	}
	return out
}
