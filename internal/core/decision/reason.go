package decision

import (
	"fmt"
	"strings"
)

// ReasonCode is a stable, machine-readable explanation fragment.
//
// Codes are contract, not prose: dashboards group by them, alerts fire on them,
// and customer runbooks reference them. Renaming one is a breaking change, so
// they are declared here rather than formatted at call sites.
type ReasonCode string

const (
	// Policy outcomes.
	ReasonPolicyMatch ReasonCode = "POLICY.MATCH"
	// ReasonPolicyNoMatch: no policy rule matched, so the capability grant —
	// which already denied anything ungranted before policy ran — decides.
	// Formerly "POLICY.NO_MATCH_DEFAULT_DENY", a misnomer that appeared on
	// ALLOW decisions; records written under the old name still verify.
	ReasonPolicyNoMatch     ReasonCode = "POLICY.NO_MATCH_GRANT_PERMITS"
	ReasonPolicyConflict    ReasonCode = "POLICY.CONFLICT_RESOLVED_DENY"
	ReasonPolicyBundleStale ReasonCode = "POLICY.BUNDLE_STALE"

	// Identity and tenancy.
	ReasonIdentityUnverified   ReasonCode = "IDENTITY.UNVERIFIED_ASSERTION"
	ReasonIdentityRoleMismatch ReasonCode = "IDENTITY.ROLE_MISMATCH"
	ReasonTenantMismatch       ReasonCode = "IDENTITY.TENANT_MISMATCH"

	// Capability and registry.
	ReasonCapabilityMissing ReasonCode = "CAPABILITY.NOT_GRANTED"
	ReasonToolUnknown       ReasonCode = "TOOL.UNKNOWN"
	ReasonToolQuarantined   ReasonCode = "TOOL.QUARANTINED"
	ReasonToolManifestDrift ReasonCode = "TOOL.MANIFEST_DRIFT"
	ReasonOperationUnknown  ReasonCode = "TOOL.OPERATION_UNKNOWN"

	// Declared properties of the action.
	ReasonToolSensitivity    ReasonCode = "TOOL.SENSITIVITY"
	ReasonActionIrreversible ReasonCode = "ACTION.IRREVERSIBLE"

	// Context and content.
	ReasonUntrustedContent ReasonCode = "CONTEXT.UNTRUSTED_CONTENT"
	ReasonSecretDetected   ReasonCode = "CONTENT.SECRET_DETECTED"
	ReasonPIIDetected      ReasonCode = "CONTENT.PII_DETECTED"
	// ReasonInjectionSuspected: prompt-injection indicators were found in the
	// action's parameters or in content this session read. A signal only.
	ReasonInjectionSuspected ReasonCode = "CONTENT.INJECTION_SUSPECTED"
	// ReasonSessionTainted: content read earlier in this session was flagged, so
	// the action is treated as triggered by untrusted content.
	ReasonSessionTainted ReasonCode = "CONTEXT.SESSION_TAINTED"

	// Request integrity.
	ReasonContractExpired    ReasonCode = "REQUEST.EXPIRED"
	ReasonNonceReplayed      ReasonCode = "REQUEST.NONCE_REPLAYED"
	ReasonParamsHashMismatch ReasonCode = "REQUEST.PARAMETERS_HASH_MISMATCH"

	// Behaviour.
	ReasonNovelTool        ReasonCode = "BEHAVIOR.NOVEL_TOOL"
	ReasonNovelDestination ReasonCode = "BEHAVIOR.NOVEL_DESTINATION"
	ReasonVelocityExceeded ReasonCode = "BEHAVIOR.VELOCITY_EXCEEDED"

	// Availability.
	ReasonDegradedFailClosed ReasonCode = "AVAILABILITY.DEGRADED_FAIL_CLOSED"
	ReasonDegradedFailOpen   ReasonCode = "AVAILABILITY.DEGRADED_FAIL_OPEN"

	// Approval lifecycle.
	ReasonApprovalRequired ReasonCode = "APPROVAL.REQUIRED"
	ReasonApprovalGranted  ReasonCode = "APPROVAL.GRANTED"
	ReasonApprovalDenied   ReasonCode = "APPROVAL.DENIED"
	ReasonApprovalTimedOut ReasonCode = "APPROVAL.TIMED_OUT"
)

// Reason is one contributing explanation for a decision.
type Reason struct {
	Code ReasonCode

	// Detail is a short, operator-facing clarification. It must never contain
	// parameter values, secrets, or PII: reasons are shown in dashboards and
	// shipped to the control plane, which by default holds no content.
	Detail string

	// Policy names the policy and version that produced this reason, in
	// "name@version" form. Empty for reasons not sourced from a policy.
	Policy string

	// RiskWeight is this reason's contribution to the risk score, when it came
	// from a risk signal. Zero for reasons that carry no score.
	RiskWeight int
}

// Validate reports whether the reason is usable.
func (r Reason) Validate() error {
	if strings.TrimSpace(string(r.Code)) == "" {
		return fmt.Errorf("decision: reason code is required")
	}
	if r.RiskWeight < 0 {
		return fmt.Errorf("decision: reason %s has negative risk weight %d", r.Code, r.RiskWeight)
	}
	return nil
}

func (r Reason) String() string {
	if r.Detail == "" {
		return string(r.Code)
	}
	return string(r.Code) + ": " + r.Detail
}
