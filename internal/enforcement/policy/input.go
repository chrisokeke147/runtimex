package policy

import (
	"bytes"
	"encoding/json"
	"sort"

	"github.com/cedar-policy/cedar-go"
	"github.com/cedar-policy/cedar-go/types"
	"github.com/chrisokeke147/runtimex/internal/core/actioncontract"
	"github.com/chrisokeke147/runtimex/internal/core/tool"
)

// Input is everything a policy may read about one attempted action.
//
// It is built by the PDP from the ActionContract, the resolved tool, and
// RuntimeX-derived signals. A caller never constructs it directly, which is
// what keeps a compromised agent from asserting its own risk score or claiming
// its content is trusted.
type Input struct {
	AgentName    string
	AgentVersion string

	// SubjectRole is populated only when the principal was RuntimeX-verified.
	// An unverified role never reaches a policy, so a rule matching
	// subject.role == "driver" cannot be satisfied by an agent's own claim.
	SubjectRole     string
	SubjectID       string
	AssertionSource string

	ToolName      string
	Operation     string
	Sensitivity   tool.Sensitivity
	Reversibility tool.Reversibility

	Resource actioncontract.Resource

	Parameters actioncontract.Parameters

	UntrustedContent   bool
	SourceKinds        []string
	Environment        string
	Destination        string
	DataClassification []string

	RiskScore int

	// ApprovalGranted is true only when a prior approval for this exact action
	// has been recorded. It lets a require_approval rule stop matching once the
	// approval exists, so re-evaluation after approval yields ALLOW.
	ApprovalGranted bool
}

// NewInput builds policy input from a contract and its resolved operation.
func NewInput(ac actioncontract.ActionContract, op tool.Operation, riskScore int, approvalGranted bool) Input {
	in := Input{
		AgentName:          ac.Principal.Agent.Name,
		AgentVersion:       ac.Principal.Agent.Version,
		AssertionSource:    string(ac.Principal.AssertionSource),
		ToolName:           ac.ToolName,
		Operation:          ac.Operation,
		Sensitivity:        op.Sensitivity,
		Reversibility:      op.Reversibility,
		Resource:           ac.Resource,
		Parameters:         ac.Parameters,
		UntrustedContent:   ac.Context.HasUntrustedContent(),
		Environment:        ac.Context.Environment,
		Destination:        ac.Destination,
		DataClassification: ac.DataClassification,
		RiskScore:          riskScore,
		ApprovalGranted:    approvalGranted,
	}
	if role, ok := ac.Principal.TrustedSubjectRole(); ok {
		in.SubjectRole = role
	}
	if ac.Principal.Subject != nil {
		in.SubjectID = string(ac.Principal.Subject.ID)
	}
	kinds := map[string]struct{}{}
	for _, s := range ac.Context.Provenance {
		kinds[s.Kind] = struct{}{}
	}
	for k := range kinds {
		in.SourceKinds = append(in.SourceKinds, k)
	}
	sort.Strings(in.SourceKinds)
	return in
}

// ActionQualified is the "tool.operation" name.
func (in Input) ActionQualified() string { return in.ToolName + "." + in.Operation }

// ResourceKey renders the resource for the Cedar entity id.
func (in Input) ResourceKey() string {
	if in.Resource.IsZero() {
		return "*"
	}
	return in.Resource.String()
}

// cedarContext renders the input as a Cedar context record.
//
// Every whitelisted field is populated on every request, so a rule referencing
// one always evaluates rather than erroring. The generated `has` guards remain
// as defence in depth for params, which is caller-supplied and open-ended.
func (in Input) cedarContext() types.Record {
	m := cedar.RecordMap{
		"agent_name":          types.String(in.AgentName),
		"agent_version":       types.String(in.AgentVersion),
		"subject_role":        types.String(in.SubjectRole),
		"subject_id":          types.String(in.SubjectID),
		"assertion_source":    types.String(in.AssertionSource),
		"tool_name":           types.String(in.ToolName),
		"operation":           types.String(in.Operation),
		"action_qualified":    types.String(in.ActionQualified()),
		"tool_sensitivity":    types.Long(in.Sensitivity),
		"tool_reversibility":  types.Long(in.Reversibility),
		"untrusted_content":   types.Boolean(in.UntrustedContent),
		"environment":         types.String(in.Environment),
		"destination":         types.String(in.Destination),
		"risk_score":          types.Long(in.RiskScore),
		"approval_granted":    types.Boolean(in.ApprovalGranted),
		"data_classification": stringSet(in.DataClassification),
		"source_kinds":        stringSet(in.SourceKinds),
		"params":              paramsRecord(in.Parameters),
	}
	return cedar.NewRecord(m)
}

func stringSet(ss []string) types.Set {
	vals := make([]types.Value, 0, len(ss))
	for _, s := range ss {
		vals = append(vals, types.String(s))
	}
	return cedar.NewSet(vals...)
}

// paramsRecord converts caller parameters into a Cedar record.
//
// Numbers are decoded with json.Number and admitted only when integral.
// Non-integral values are omitted rather than approximated: Cedar compares
// decimals through methods rather than operators, and an authorization decision
// must not turn on a silently lossy float conversion. A policy referencing an
// omitted path simply does not match, because its generated `has` guard fails.
func paramsRecord(p actioncontract.Parameters) types.Record {
	raw := p.Raw()
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return cedar.NewRecord(cedar.RecordMap{})
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return cedar.NewRecord(cedar.RecordMap{})
	}
	rec, _ := toCedarRecord(obj)
	return rec
}

func toCedarRecord(m map[string]any) (types.Record, bool) {
	out := cedar.RecordMap{}
	for k, val := range m {
		cv, ok := toCedarValue(val)
		if !ok {
			continue
		}
		out[types.String(k)] = cv
	}
	return cedar.NewRecord(out), true
}

func toCedarValue(v any) (types.Value, bool) {
	switch t := v.(type) {
	case nil:
		return nil, false
	case bool:
		return types.Boolean(t), true
	case string:
		return types.String(t), true
	case json.Number:
		i, err := t.Int64()
		if err != nil {
			return nil, false // non-integral: omitted, see paramsRecord
		}
		return types.Long(i), true
	case []any:
		vals := make([]types.Value, 0, len(t))
		for _, e := range t {
			cv, ok := toCedarValue(e)
			if !ok {
				continue
			}
			vals = append(vals, cv)
		}
		return cedar.NewSet(vals...), true
	case map[string]any:
		rec, ok := toCedarRecord(t)
		return rec, ok
	default:
		return nil, false
	}
}
