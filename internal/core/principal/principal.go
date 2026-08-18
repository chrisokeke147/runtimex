package principal

import (
	"fmt"
	"strings"
)

// Identifier types. Distinct types prevent accidentally passing a tenant where
// an agent is expected — a class of bug that would be a cross-tenant defect.
type (
	TenantID  string
	AgentID   string
	SubjectID string
	SessionID string
)

// AssertionSource records how a principal's attributes were established.
//
// This exists because the difference between "the agent told us it is a driver"
// and "we verified it is a driver" is the entire security model. Policies can
// require RuntimeX-verified attributes; see the role-must-be-server-asserted
// rule in the TRY policy pack.
type AssertionSource string

const (
	// AssertionSourceUnverified means attributes arrived without verification.
	AssertionSourceUnverified AssertionSource = "unverified"

	// AssertionSourceAgentClaimed means the agent asserted this about itself.
	// Recorded for audit and never trusted for authorization.
	AssertionSourceAgentClaimed AssertionSource = "agent_claimed"

	// AssertionSourceRuntimeXVerified means RuntimeX authenticated the caller
	// and resolved these attributes itself. The only trusted value.
	AssertionSourceRuntimeXVerified AssertionSource = "runtimex_verified"
)

// Trusted reports whether attributes from this source may be used to make an
// authorization decision.
func (a AssertionSource) Trusted() bool {
	return a == AssertionSourceRuntimeXVerified
}

// Valid reports whether a is a known assertion source.
func (a AssertionSource) Valid() bool {
	switch a {
	case AssertionSourceUnverified, AssertionSourceAgentClaimed, AssertionSourceRuntimeXVerified:
		return true
	}
	return false
}

// Agent identifies an autonomous AI workload.
//
// Version is part of the identity, not metadata: an agent's permissions are
// granted to a specific version, so that shipping new agent behaviour does not
// silently inherit the prior version's capabilities.
type Agent struct {
	ID      AgentID
	Name    string
	Version string
}

// Subject is the human (or upstream principal) on whose behalf the agent acts.
//
// Role is authoritative only when the enclosing Principal is RuntimeX-verified.
type Subject struct {
	ID   SubjectID
	Type string // "user", "service", ...
	Role string
}

// Principal is the complete answer to "who is acting".
type Principal struct {
	Tenant          TenantID
	Agent           Agent
	Subject         *Subject // nil when the agent acts autonomously
	Session         SessionID
	AssertionSource AssertionSource
}

// OnBehalfOf reports whether the agent is acting for a subject.
func (p Principal) OnBehalfOf() bool { return p.Subject != nil }

// SubjectRole returns the subject's role, or "" when the agent acts
// autonomously. It does not consider trust; callers that need a trusted role
// must check AssertionSource.Trusted first, or use TrustedSubjectRole.
func (p Principal) SubjectRole() string {
	if p.Subject == nil {
		return ""
	}
	return p.Subject.Role
}

// TrustedSubjectRole returns the subject's role only when this principal was
// verified by RuntimeX. It returns ("", false) otherwise.
//
// Authorization code should prefer this over SubjectRole so that an unverified
// role cannot reach a policy decision through an ordinary field read.
func (p Principal) TrustedSubjectRole() (string, bool) {
	if !p.AssertionSource.Trusted() || p.Subject == nil {
		return "", false
	}
	return p.Subject.Role, true
}

// String renders a stable, log-safe identifier. It deliberately omits the
// subject role, which may be sensitive in some deployments.
func (p Principal) String() string {
	s := fmt.Sprintf("tenant=%s agent=%s@%s", p.Tenant, p.Agent.ID, p.Agent.Version)
	if p.Subject != nil {
		s += " subject=" + string(p.Subject.ID)
	}
	return s
}

// Validate reports whether the principal is structurally usable.
//
// It deliberately does not check AssertionSource.Trusted: an unverified
// principal is a valid thing to construct and record. Refusing to *authorize*
// on it is the policy layer's job, not this type's.
func (p Principal) Validate() error {
	if strings.TrimSpace(string(p.Tenant)) == "" {
		return fmt.Errorf("principal: tenant is required")
	}
	if strings.TrimSpace(string(p.Agent.ID)) == "" {
		return fmt.Errorf("principal: agent id is required")
	}
	if strings.TrimSpace(p.Agent.Version) == "" {
		return fmt.Errorf("principal: agent version is required")
	}
	if !p.AssertionSource.Valid() {
		return fmt.Errorf("principal: unknown assertion source %q", p.AssertionSource)
	}
	if p.Subject != nil {
		if strings.TrimSpace(string(p.Subject.ID)) == "" {
			return fmt.Errorf("principal: subject present but subject id is empty")
		}
		if strings.TrimSpace(p.Subject.Type) == "" {
			return fmt.Errorf("principal: subject present but subject type is empty")
		}
	}
	return nil
}
