package tool

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

type (
	ID          string
	OperationID string
)

// Status controls whether a tool may be invoked at all.
type Status string

const (
	// StatusActive: registered, manifest verified, invocable subject to policy.
	StatusActive Status = "active"

	// StatusQuarantined: the tool's manifest drifted from the approved digest,
	// or an operator quarantined it. Never invocable, regardless of policy or
	// capability grants. Quarantine sits *below* policy so that a permissive
	// policy cannot resurrect a poisoned tool.
	StatusQuarantined Status = "quarantined"

	// StatusDisabled: administratively turned off. Never invocable.
	StatusDisabled Status = "disabled"
)

// Invocable reports whether a tool in this status may be called.
func (s Status) Invocable() bool { return s == StatusActive }

// Operation is a single verb exposed by a tool, e.g. "withdraw" on "wallet".
//
// Sensitivity and reversibility are declared per operation rather than per
// tool, because "wallet.balance" and "wallet.withdraw" have nothing in common
// from a risk perspective.
type Operation struct {
	Name          string
	Description   string
	Sensitivity   Sensitivity
	Reversibility Reversibility

	// ParamSchema is the JSON Schema the operation's parameters must satisfy.
	// Stored as raw bytes: this package does not validate schemas, it pins them.
	ParamSchema []byte

	// CompensatingOperation names the operation that undoes this one, when
	// Reversibility is Compensable. Recorded so incident response has a defined
	// remediation path rather than an improvised one.
	CompensatingOperation string
}

// Consequential reports whether this operation is one whose unauthorized
// execution causes real harm.
//
// This single predicate selects fail-closed behaviour when RuntimeX cannot
// reach a decision. An operation is consequential when it is highly sensitive
// OR when it cannot be freely undone. Either condition suffices: a
// low-sensitivity irreversible action and a high-sensitivity reversible one are
// both things we refuse to let through on a coin flip.
func (o Operation) Consequential() bool {
	return o.Sensitivity >= SensitivityHigh || o.Reversibility != ReversibilityReversible
}

// Validate reports whether the operation is structurally usable.
func (o Operation) Validate() error {
	if strings.TrimSpace(o.Name) == "" {
		return fmt.Errorf("tool: operation name is required")
	}
	if !o.Sensitivity.Valid() {
		return fmt.Errorf("tool: operation %q has invalid sensitivity %q", o.Name, o.Sensitivity)
	}
	if !o.Reversibility.Valid() {
		return fmt.Errorf("tool: operation %q has invalid reversibility %q", o.Name, o.Reversibility)
	}
	if o.Reversibility == ReversibilityCompensable && strings.TrimSpace(o.CompensatingOperation) == "" {
		return fmt.Errorf("tool: operation %q is compensable but names no compensating operation", o.Name)
	}
	return nil
}

// Manifest is the tool interface exactly as it was advertised when approved.
//
// The digest covers everything the model can read, and therefore everything an
// attacker can use to steer it: names, descriptions, and parameter schemas.
type Manifest struct {
	ToolName    string
	Description string
	Operations  []Operation

	// Digest is the hex SHA-256 over the canonical encoding of the fields
	// above, produced by ComputeDigest.
	Digest string
}

// ComputeDigest derives the manifest digest deterministically.
//
// Determinism matters more than the specific encoding: the same advertised
// interface must always produce the same digest, on any machine, in any
// operation order, or drift detection produces false quarantines. Operations
// are sorted by name, and every field is length-prefixed so no rearrangement of
// field values can collide with a different manifest.
func (m Manifest) ComputeDigest() string {
	ops := make([]Operation, len(m.Operations))
	copy(ops, m.Operations)
	sort.Slice(ops, func(i, j int) bool { return ops[i].Name < ops[j].Name })

	h := sha256.New()
	writeField := func(s string) {
		fmt.Fprintf(h, "%d:", len(s))
		h.Write([]byte(s))
	}
	writeField(m.ToolName)
	writeField(m.Description)
	fmt.Fprintf(h, "ops=%d:", len(ops))
	for _, o := range ops {
		writeField(o.Name)
		writeField(o.Description)
		writeField(o.Sensitivity.String())
		writeField(o.Reversibility.String())
		writeField(string(o.ParamSchema))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// VerifyDigest recomputes the digest and reports whether it matches the pinned
// value.
//
// Called before every invocation, not only at registration: a tool server can
// change its advertised interface at any time, and the window between
// registration and use is exactly where tool poisoning lives.
func (m Manifest) VerifyDigest() error {
	if m.Digest == "" {
		return fmt.Errorf("tool: manifest for %q has no pinned digest", m.ToolName)
	}
	if got := m.ComputeDigest(); got != m.Digest {
		return &DriftError{ToolName: m.ToolName, Pinned: m.Digest, Observed: got}
	}
	return nil
}

// DriftError reports that a tool's advertised interface changed after approval.
//
// Deliberately a distinct type: callers must be able to react to drift
// specifically (quarantine the tool, raise a security event) rather than
// treating it as a generic validation failure.
type DriftError struct {
	ToolName string
	Pinned   string
	Observed string
}

func (e *DriftError) Error() string {
	return fmt.Sprintf("tool: manifest drift for %q: pinned %s, observed %s",
		e.ToolName, e.Pinned, e.Observed)
}

// Tool is a registered capability surface an agent may be granted access to.
type Tool struct {
	ID     ID
	Name   string
	Source string // origin: MCP server URL, internal service name, etc.
	Status Status
	Manifest
}

// Operation looks up an operation by name.
func (t Tool) Operation(name string) (Operation, bool) {
	for _, o := range t.Operations {
		if o.Name == name {
			return o, true
		}
	}
	return Operation{}, false
}

// Validate reports whether the tool is structurally usable.
func (t Tool) Validate() error {
	if strings.TrimSpace(string(t.ID)) == "" {
		return fmt.Errorf("tool: id is required")
	}
	if strings.TrimSpace(t.Name) == "" {
		return fmt.Errorf("tool: name is required")
	}
	if strings.TrimSpace(t.Source) == "" {
		return fmt.Errorf("tool %q: source is required", t.Name)
	}
	switch t.Status {
	case StatusActive, StatusQuarantined, StatusDisabled:
	default:
		return fmt.Errorf("tool %q: unknown status %q", t.Name, t.Status)
	}
	if len(t.Operations) == 0 {
		return fmt.Errorf("tool %q: at least one operation is required", t.Name)
	}
	seen := make(map[string]struct{}, len(t.Operations))
	for _, o := range t.Operations {
		if err := o.Validate(); err != nil {
			return fmt.Errorf("tool %q: %w", t.Name, err)
		}
		if _, dup := seen[o.Name]; dup {
			return fmt.Errorf("tool %q: duplicate operation %q", t.Name, o.Name)
		}
		seen[o.Name] = struct{}{}
	}
	return nil
}
