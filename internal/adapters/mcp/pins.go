// Package mcp is a Model Context Protocol proxy that puts RuntimeX between an
// MCP client (the agent host) and an MCP server (the tools).
//
// It is an adapter: RuntimeX's engine knows nothing about MCP. The proxy
// consumes the engine through the same /v1/decide API any client uses, and
// applies obligations and response screening through the same shared packages
// as /v1/execute.
//
// # What it enforces
//
//   - Manifest pinning. Every tool the server lists is hashed (name, description,
//     input schema) and compared with a reviewed pin file. A tool that is not
//     pinned, or whose description or schema changed after review — the MCP
//     "tool poisoning" attack — is removed from the list the model sees and
//     refused if called anyway.
//   - Authorization. Every tools/call is decided by RuntimeX before the server
//     sees it. A DENY or REQUIRE_APPROVAL returns a tool error to the model and
//     the server is never called. If RuntimeX cannot decide, the call fails
//     closed.
//   - Obligations. Redactions and caps are applied to the call's arguments
//     before forwarding.
//   - Response screening. A tool result containing a secret or a card number is
//     withheld from the model.
//   - Deny by default. Until a tools/list has been verified, every call is
//     refused; a tools/list_changed notification revokes approval until the
//     tools are listed and verified again.
package mcp

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/chrisokeke147/runtimex/internal/core/actioncontract"
)

// Tool is the part of an MCP tool definition the model reads, and therefore the
// part an attacker would change to poison it.
type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
}

// Digest is the SHA-256 of the tool's canonical JSON form. Canonicalization
// (sorted keys, no insignificant whitespace) means reformatting a schema does
// not change the digest, while any change to its content does.
func Digest(t Tool) (string, error) {
	doc := map[string]any{"name": t.Name, "description": t.Description}
	if len(t.InputSchema) > 0 {
		var schema any
		if err := json.Unmarshal(t.InputSchema, &schema); err != nil {
			return "", fmt.Errorf("mcp: tool %q has an invalid input schema: %w", t.Name, err)
		}
		doc["inputSchema"] = schema
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return "", err
	}
	p, err := actioncontract.ParametersFromJSON(raw)
	if err != nil {
		return "", err
	}
	canon, err := p.Canonical()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}

// Pins records the reviewed digest of each approved tool.
type Pins struct {
	Server string            `json:"server"`
	Tools  map[string]string `json:"tools"` // tool name -> digest
}

// Approved reports whether a tool matches its pin exactly.
func (p Pins) Approved(t Tool) (bool, string) {
	want, ok := p.Tools[t.Name]
	if !ok {
		return false, "not pinned"
	}
	got, err := Digest(t)
	if err != nil {
		return false, "invalid definition"
	}
	if got != want {
		return false, "definition changed since it was pinned"
	}
	return true, ""
}

// LoadPins reads a pin file.
func LoadPins(path string) (Pins, error) {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return Pins{}, fmt.Errorf("mcp: cannot read pins: %w", err)
	}
	var p Pins
	if err := json.Unmarshal(b, &p); err != nil {
		return Pins{}, fmt.Errorf("mcp: pins file is invalid: %w", err)
	}
	if p.Tools == nil {
		p.Tools = map[string]string{}
	}
	return p, nil
}

// Save writes the pin file (0600), with tools in a stable order for review.
func (p Pins) Save(path string) error {
	names := make([]string, 0, len(p.Tools))
	for n := range p.Tools {
		names = append(names, n)
	}
	sort.Strings(names)
	ordered := make(map[string]string, len(names))
	for _, n := range names {
		ordered[n] = p.Tools[n]
	}
	b, err := json.MarshalIndent(Pins{Server: p.Server, Tools: ordered}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Clean(path), append(b, '\n'), 0o600)
}
