// Package tools is the tool registry and capability grant store.
//
// # Security boundary
//
// This package is where deny-by-default lives. Before any policy runs, an
// action must clear four gates: the tool is registered, it is not quarantined,
// its manifest still matches the digest approved at registration, and the agent
// holds an explicit grant for the operation. A failure at any gate is a denial
// with a specific reason code, and no policy can override it.
//
// Quarantine deliberately sits below policy. A poisoned tool must not be
// reachable through a permissive rule.
//
// Every lookup is tenant-scoped, and the tenant comes from the authenticated
// principal rather than from anything the caller supplied.
//
// # Threats addressed
//
//   - Tool poisoning (OWASP ASI04): manifest digests are re-verified on every
//     resolution, not only at registration.
//   - Excessive agency (ASI02): capabilities are explicit grants; there is no
//     inference from tool names and no transitive delegation.
//   - Cross-tenant access: tenant scoping is enforced on every read and write.
package tools

import (
	"errors"
	"fmt"
	"github.com/chrisokeke147/runtimex/internal/core/decision"
	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/core/tool"
)

// ResolutionError reports why an action could not be resolved to a permitted
// tool operation.
//
// It carries a reason code so the PDP can record a specific denial rather than
// a generic failure.
type ResolutionError struct {
	Code   decision.ReasonCode
	Detail string
}

func (e *ResolutionError) Error() string {
	return fmt.Sprintf("tools: %s: %s", e.Code, e.Detail)
}

// Grant is an explicit capability: this agent may invoke this operation.
type Grant struct {
	Tenant    principal.TenantID
	AgentName string
	ToolName  string
	Operation string
}

func (g Grant) key() string {
	return string(g.Tenant) + "\x00" + g.AgentName + "\x00" + g.ToolName + "\x00" + g.Operation
}

// ErrToolNotFound reports that a tool does not exist for a tenant.
var ErrToolNotFound = errors.New("tools: unknown tool")

// Registry stores tools and capability grants and runs the pre-policy gates.
//
// Storage is delegated to a Backend; the Registry holds the security logic —
// digest pinning, quarantine, and the resolution order. The default backend is
// in-memory, which is correct for a stateless data plane that loads its registry
// from a signed bundle. A durable backend (see internal/persistence) is selected
// at wiring time without changing anything here.
type Registry struct {
	backend Backend
}

// NewRegistry builds a registry over an in-memory backend.
func NewRegistry() *Registry {
	return &Registry{backend: NewMemoryBackend()}
}

// NewRegistryWithBackend builds a registry over a specific backend, such as a
// durable one.
func NewRegistryWithBackend(b Backend) *Registry {
	return &Registry{backend: b}
}

func toolKey(t principal.TenantID, name string) string { return string(t) + "\x00" + name }

// Register adds or replaces a tool, pinning its manifest digest.
//
// The digest is computed here rather than accepted from the caller: a
// registration that carried its own digest would let a poisoned manifest
// pin itself as approved.
func (r *Registry) Register(tenant principal.TenantID, t tool.Tool) error {
	if tenant == "" {
		return errors.New("tools: tenant is required")
	}
	t.Manifest.Digest = t.Manifest.ComputeDigest()
	if err := t.Validate(); err != nil {
		return err
	}
	return r.backend.PutTool(tenant, t)
}

// Grant records a capability.
func (r *Registry) Grant(g Grant) error {
	if g.Tenant == "" || g.AgentName == "" || g.ToolName == "" || g.Operation == "" {
		return errors.New("tools: grant requires tenant, agent, tool and operation")
	}
	return r.backend.PutGrant(g)
}

// Revoke removes a capability. A storage failure is returned rather than
// swallowed: an operator revoking access during an incident must know whether
// it took effect.
func (r *Registry) Revoke(g Grant) error {
	if err := r.backend.DeleteGrant(g); err != nil {
		return fmt.Errorf("tools: cannot revoke grant: %w", err)
	}
	return nil
}

// SetStatus sets a tool's status (active, quarantined, disabled). Re-activating
// a tool does not bypass integrity: Resolve still checks the manifest digest.
func (r *Registry) SetStatus(tenant principal.TenantID, toolName string, status tool.Status) error {
	switch status {
	case tool.StatusActive, tool.StatusQuarantined, tool.StatusDisabled:
	default:
		return fmt.Errorf("tools: unknown status %q", status)
	}
	if err := r.backend.SetToolStatus(tenant, toolName, status); err != nil {
		return fmt.Errorf("tools: cannot set status of %q: %w", toolName, err)
	}
	return nil
}

// Quarantine marks a tool unusable. Used when drift is detected and by
// operators responding to an incident.
func (r *Registry) Quarantine(tenant principal.TenantID, toolName string) error {
	if err := r.backend.SetToolStatus(tenant, toolName, tool.StatusQuarantined); err != nil {
		return fmt.Errorf("tools: cannot quarantine %q: %w", toolName, err)
	}
	return nil
}

// Tool returns a registered tool. A storage error is reported as "not found",
// so callers that only need existence are not forced to handle it; the
// security-critical read is Resolve, which surfaces errors.
func (r *Registry) Tool(tenant principal.TenantID, name string) (tool.Tool, bool) {
	t, ok, err := r.backend.GetTool(tenant, name)
	if err != nil {
		return tool.Tool{}, false
	}
	return t, ok
}

// Resolve runs every pre-policy gate and returns the operation to be authorized.
//
// Order matters and is deliberate: existence, then quarantine, then manifest
// integrity, then the operation, then the capability grant. Integrity is
// checked before the grant so that a drifted tool reports drift rather than
// reporting a missing capability, which would send an operator hunting in the
// wrong place.
func (r *Registry) Resolve(p principal.Principal, toolName, operation string) (tool.Tool, tool.Operation, error) {
	t, ok, err := r.backend.GetTool(p.Tenant, toolName)
	if err != nil {
		// A storage failure is not a non-match. Reporting it as "unknown tool"
		// would fail closed (the tool is unusable) while telling the operator
		// the wrong thing; the detail carries the real cause.
		return tool.Tool{}, tool.Operation{}, &ResolutionError{
			Code:   decision.ReasonToolUnknown,
			Detail: fmt.Sprintf("tool %q could not be read: %v", toolName, err),
		}
	}
	if !ok {
		return tool.Tool{}, tool.Operation{}, &ResolutionError{
			Code:   decision.ReasonToolUnknown,
			Detail: fmt.Sprintf("tool %q is not registered for this tenant", toolName),
		}
	}
	if !t.Status.Invocable() {
		return tool.Tool{}, tool.Operation{}, &ResolutionError{
			Code:   decision.ReasonToolQuarantined,
			Detail: fmt.Sprintf("tool %q is %s", toolName, t.Status),
		}
	}
	if err := t.VerifyDigest(); err != nil {
		var drift *tool.DriftError
		if errors.As(err, &drift) {
			return tool.Tool{}, tool.Operation{}, &ResolutionError{
				Code: decision.ReasonToolManifestDrift,
				Detail: fmt.Sprintf("tool %q manifest changed after approval (pinned %s, observed %s)",
					toolName, short(drift.Pinned), short(drift.Observed)),
			}
		}
		return tool.Tool{}, tool.Operation{}, &ResolutionError{
			Code:   decision.ReasonToolManifestDrift,
			Detail: err.Error(),
		}
	}

	op, ok := t.Operation(operation)
	if !ok {
		return tool.Tool{}, tool.Operation{}, &ResolutionError{
			Code:   decision.ReasonOperationUnknown,
			Detail: fmt.Sprintf("tool %q has no operation %q", toolName, operation),
		}
	}

	g := Grant{Tenant: p.Tenant, AgentName: p.Agent.Name, ToolName: toolName, Operation: operation}
	granted, err := r.backend.HasGrant(g)
	if err != nil {
		return tool.Tool{}, tool.Operation{}, &ResolutionError{
			Code:   decision.ReasonCapabilityMissing,
			Detail: fmt.Sprintf("capability for %s.%s could not be read: %v", toolName, operation, err),
		}
	}
	if !granted {
		return tool.Tool{}, tool.Operation{}, &ResolutionError{
			Code: decision.ReasonCapabilityMissing,
			Detail: fmt.Sprintf("agent %q holds no grant for %s.%s",
				p.Agent.Name, toolName, operation),
		}
	}

	return t, op, nil
}

func short(digest string) string {
	if len(digest) <= 12 {
		return digest
	}
	return digest[:12]
}
