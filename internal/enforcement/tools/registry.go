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
	"sync"

	"github.com/runtimex/runtimex/internal/core/decision"
	"github.com/runtimex/runtimex/internal/core/principal"
	"github.com/runtimex/runtimex/internal/core/tool"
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

// Registry stores tools and capability grants.
//
// The in-memory implementation is the real one for a single-node data plane:
// tools and grants are distributed as part of a signed bundle, so the data
// plane holds them rather than querying a database on the hot path. Durable
// storage belongs to the control plane.
type Registry struct {
	mu     sync.RWMutex
	tools  map[string]tool.Tool // tenant\x00toolName
	grants map[string]struct{}
}

func NewRegistry() *Registry {
	return &Registry{
		tools:  make(map[string]tool.Tool),
		grants: make(map[string]struct{}),
	}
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
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tools[toolKey(tenant, t.Name)] = t
	return nil
}

// Grant records a capability.
func (r *Registry) Grant(g Grant) error {
	if g.Tenant == "" || g.AgentName == "" || g.ToolName == "" || g.Operation == "" {
		return errors.New("tools: grant requires tenant, agent, tool and operation")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.grants[g.key()] = struct{}{}
	return nil
}

// Revoke removes a capability.
func (r *Registry) Revoke(g Grant) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.grants, g.key())
}

// Quarantine marks a tool unusable. Used when drift is detected and by
// operators responding to an incident.
func (r *Registry) Quarantine(tenant principal.TenantID, toolName string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.tools[toolKey(tenant, toolName)]
	if !ok {
		return fmt.Errorf("tools: unknown tool %q", toolName)
	}
	t.Status = tool.StatusQuarantined
	r.tools[toolKey(tenant, toolName)] = t
	return nil
}

// Tool returns a registered tool.
func (r *Registry) Tool(tenant principal.TenantID, name string) (tool.Tool, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.tools[toolKey(tenant, name)]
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
	r.mu.RLock()
	t, ok := r.tools[toolKey(p.Tenant, toolName)]
	r.mu.RUnlock()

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
	r.mu.RLock()
	_, granted := r.grants[g.key()]
	r.mu.RUnlock()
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
