package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/decision"
)

// Verdict is what the proxy needs from a RuntimeX decision.
type Verdict struct {
	DecisionID  string
	Verdict     string
	Reasons     []string
	Obligations []decision.Obligation
	Channel     string // approval channel, for REQUIRE_APPROVAL
}

// Permits reports whether the verdict allows the call to proceed. It is
// computed from the verdict name, never from any other wire field.
func (v Verdict) Permits() bool {
	return v.Verdict == string(decision.VerdictAllow) || v.Verdict == string(decision.VerdictAllowWithObligations)
}

// Decider asks RuntimeX for a decision on one tool call.
type Decider interface {
	// Decide authorizes one tool call in a RuntimeX session.
	Decide(ctx context.Context, session, tool, operation string, args json.RawMessage) (Verdict, error)
	// Inspect reports content the agent read (a tool result) so injection
	// indicators taint the session before its next decision.
	Inspect(ctx context.Context, session, uri, text string) error
}

// HTTPDecider calls a RuntimeX gateway's /v1/decide.
type HTTPDecider struct {
	BaseURL string
	Key     string // data-plane API key
	Subject string // optional: the subject the agent acts for
	Session string

	// Server names the MCP server in provenance.
	Server string
	// UntrustedContext marks the agent's context as untrusted input, which arms
	// RuntimeX's untrusted-content rules. An MCP agent typically reads content it
	// did not write (web pages, files, other tools' output), so this defaults to
	// true in the CLI.
	UntrustedContext bool

	Client *http.Client
}

type decideWire struct {
	DecisionID string `json:"decision_id"`
	Verdict    string `json:"verdict"`
	Reasons    []struct {
		Code string `json:"code"`
	} `json:"reasons"`
	Obligations []struct {
		Kind  string   `json:"kind"`
		Paths []string `json:"paths"`
		Path  string   `json:"path"`
		Max   int64    `json:"max"`
	} `json:"obligations"`
	Approval *struct {
		Channel string `json:"channel"`
	} `json:"approval"`
}

// sessionOr uses the per-call session when there is one, else the configured one.
func (d HTTPDecider) sessionOr(s string) string {
	if s != "" {
		return s
	}
	return d.Session
}

func (d HTTPDecider) client() *http.Client {
	if d.Client != nil {
		return d.Client
	}
	return &http.Client{Timeout: 10 * time.Second}
}

// Inspect implements Decider by posting the content to /v1/inspect.
func (d HTTPDecider) Inspect(ctx context.Context, session, uri, text string) error {
	session = d.sessionOr(session)
	if session == "" && d.Subject == "" {
		return errors.New("mcp: no session or subject to attach findings to")
	}
	raw, err := json.Marshal(map[string]any{
		"session": session, "subject_id": d.Subject,
		"sources": []map[string]string{{"uri": uri, "kind": "mcp.result", "text": text}},
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(d.BaseURL, "/")+"/v1/inspect", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+d.Key)
	resp, err := d.client().Do(req)
	if err != nil {
		return fmt.Errorf("mcp: RuntimeX unreachable: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("mcp: RuntimeX inspect returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// Decide implements Decider. Any failure to obtain a decision is an error, which
// the proxy treats as fail-closed.
func (d HTTPDecider) Decide(ctx context.Context, session, tool, operation string, args json.RawMessage) (Verdict, error) {
	if len(bytes.TrimSpace(args)) == 0 {
		args = json.RawMessage("{}")
	}
	body := map[string]any{
		"tool":       tool,
		"operation":  operation,
		"parameters": args,
		"subject_id": d.Subject,
		"session":    d.sessionOr(session),
	}
	if d.UntrustedContext {
		body["sources"] = []map[string]any{{"uri": "mcp://" + d.Server, "kind": "mcp.agent", "untrusted": true}}
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return Verdict{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(d.BaseURL, "/")+"/v1/decide", bytes.NewReader(raw))
	if err != nil {
		return Verdict{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+d.Key)

	resp, err := d.client().Do(req)
	if err != nil {
		return Verdict{}, fmt.Errorf("mcp: RuntimeX unreachable: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return Verdict{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return Verdict{}, fmt.Errorf("mcp: RuntimeX returned HTTP %d", resp.StatusCode)
	}
	var w decideWire
	if err := json.Unmarshal(data, &w); err != nil {
		return Verdict{}, errors.New("mcp: RuntimeX returned an unreadable decision")
	}
	v := Verdict{DecisionID: w.DecisionID, Verdict: w.Verdict}
	for _, r := range w.Reasons {
		v.Reasons = append(v.Reasons, r.Code)
	}
	for _, o := range w.Obligations {
		v.Obligations = append(v.Obligations, decision.Obligation{
			Kind: decision.ObligationKind(o.Kind), Paths: o.Paths, Path: o.Path, Max: o.Max,
		})
	}
	if w.Approval != nil {
		v.Channel = w.Approval.Channel
	}
	return v, nil
}
