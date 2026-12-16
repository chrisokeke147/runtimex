package policy

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/decision"
	"gopkg.in/yaml.v3"
)

// APIVersion is the only RXPolicy schema version this build understands.
//
// An unknown version is rejected rather than best-effort parsed: silently
// ignoring fields from a newer schema would drop security controls the author
// believed were in force.
const APIVersion = "runtimex/v1"

// Effect is what a matching rule does.
type Effect string

const (
	EffectAllow                Effect = "allow"
	EffectDeny                 Effect = "deny"
	EffectRequireApproval      Effect = "require_approval"
	EffectAllowWithObligations Effect = "allow_with_obligations"
)

// severity orders effects for tie-breaking when two rules share a priority.
//
// Higher wins. The ordering is by restrictiveness, so a tie can never resolve
// in the more permissive direction.
func (e Effect) severity() int {
	switch e {
	case EffectDeny:
		return 4
	case EffectRequireApproval:
		return 3
	case EffectAllowWithObligations:
		return 2
	case EffectAllow:
		return 1
	}
	return 0
}

func (e Effect) valid() bool { return e.severity() > 0 }

// Verdict maps an effect onto the decision the caller receives.
func (e Effect) Verdict() decision.Verdict {
	switch e {
	case EffectDeny:
		return decision.VerdictDeny
	case EffectRequireApproval:
		return decision.VerdictRequireApproval
	case EffectAllowWithObligations:
		return decision.VerdictAllowWithObligations
	default:
		return decision.VerdictAllow
	}
}

// Op is a condition operator.
type Op string

const (
	OpEq         Op = "eq"
	OpNe         Op = "ne"
	OpGt         Op = "gt"
	OpGte        Op = "gte"
	OpLt         Op = "lt"
	OpLte        Op = "lte"
	OpIn         Op = "in"         // scalar field is one of a list of values
	OpContains   Op = "contains"   // set field contains a scalar
	OpIntersects Op = "intersects" // set field shares any member with a list
)

// Condition is a single test against one field.
type Condition struct {
	Field string `yaml:"field"`
	Op    Op     `yaml:"op"`
	Value any    `yaml:"value"`
}

// Match narrows a rule to particular agents, tools, and operations.
//
// An empty list, or a list containing "*", means "any". Absence is deliberately
// permissive here because narrowing happens in `when`; a rule that matches
// nothing is a bug that lint catches.
type Match struct {
	Agents     []string `yaml:"agents"`
	Tools      []string `yaml:"tools"`
	Operations []string `yaml:"operations"`
}

// Conditions is a rule's `when` block.
//
// All of All must hold, and at least one of Any must hold. Nesting stops here:
// deeper boolean structure makes rules hard to read and hard to lint, and every
// case seen so far is expressible with a second rule.
type Conditions struct {
	All []Condition `yaml:"all"`
	Any []Condition `yaml:"any"`
}

func (c Conditions) empty() bool { return len(c.All) == 0 && len(c.Any) == 0 }

// Approval carries the terms of a require_approval rule.
type Approval struct {
	Approvers     []string `yaml:"approvers"`
	Channel       string   `yaml:"channel"`
	Timeout       string   `yaml:"timeout"`
	OnTimeout     string   `yaml:"on_timeout"`
	RequireReauth bool     `yaml:"require_reauth"`
}

// ObligationSpec is an obligation as written in YAML.
type ObligationSpec struct {
	Redact    []string `yaml:"redact"`
	Constrain *struct {
		Field string `yaml:"field"`
		Max   int64  `yaml:"max"`
	} `yaml:"constrain"`
	Reason string `yaml:"reason"`
}

// Rule is one policy rule.
type Rule struct {
	Name string `yaml:"name"`

	// Priority orders rules; lower numbers win. Explicit numeric priority is
	// used instead of file order so that merging packs from different sources
	// stays deterministic.
	Priority int `yaml:"priority"`

	Effect      Effect           `yaml:"effect"`
	Match       Match            `yaml:"match"`
	When        Conditions       `yaml:"when"`
	Approval    *Approval        `yaml:"approval"`
	Obligations []ObligationSpec `yaml:"obligations"`
	Reason      string           `yaml:"reason"`
}

// Pack is a named, versioned collection of rules.
type Pack struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name    string `yaml:"name"`
		Version int    `yaml:"version"`
	} `yaml:"metadata"`
	Rules []Rule `yaml:"rules"`
}

var (
	ruleNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	packNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	// Identifiers interpolated into generated Cedar. Restricting the character
	// set is what makes generated policy text injection-proof.
	identRe = regexp.MustCompile(`^[A-Za-z0-9_.:@/-]{1,128}$`)
)

// ParsePack decodes and validates an RXPolicy document.
func ParsePack(data []byte) (Pack, error) {
	var p Pack
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true) // an unrecognised key is a typo, and a typo is a silent hole
	if err := dec.Decode(&p); err != nil {
		return Pack{}, fmt.Errorf("policy: cannot parse pack: %w", err)
	}
	if err := p.Validate(); err != nil {
		return Pack{}, err
	}
	return p, nil
}

// Validate checks the pack is structurally sound and internally consistent.
func (p Pack) Validate() error {
	if p.APIVersion != APIVersion {
		return fmt.Errorf("policy: unsupported apiVersion %q, want %q", p.APIVersion, APIVersion)
	}
	if p.Kind != "PolicyPack" {
		return fmt.Errorf("policy: unsupported kind %q, want PolicyPack", p.Kind)
	}
	if !packNameRe.MatchString(p.Metadata.Name) {
		return fmt.Errorf("policy: invalid pack name %q", p.Metadata.Name)
	}
	if p.Metadata.Version < 1 {
		return fmt.Errorf("policy: pack version must be >= 1, got %d", p.Metadata.Version)
	}
	if len(p.Rules) == 0 {
		return fmt.Errorf("policy: pack %q has no rules", p.Metadata.Name)
	}
	seen := make(map[string]struct{}, len(p.Rules))
	for i, r := range p.Rules {
		if err := r.validate(); err != nil {
			return fmt.Errorf("policy: pack %q rule[%d]: %w", p.Metadata.Name, i, err)
		}
		if _, dup := seen[r.Name]; dup {
			return fmt.Errorf("policy: pack %q has duplicate rule name %q", p.Metadata.Name, r.Name)
		}
		seen[r.Name] = struct{}{}
	}
	return nil
}

func (r Rule) validate() error {
	if !ruleNameRe.MatchString(r.Name) {
		return fmt.Errorf("invalid rule name %q (lowercase, digits and hyphens)", r.Name)
	}
	if !r.Effect.valid() {
		return fmt.Errorf("rule %q: unknown effect %q", r.Name, r.Effect)
	}
	if r.Priority < 0 {
		return fmt.Errorf("rule %q: priority must not be negative", r.Name)
	}
	if strings.TrimSpace(r.Reason) == "" {
		// Every non-allow outcome must be explainable, and the reason is what
		// an operator reads when a request is blocked.
		if r.Effect != EffectAllow {
			return fmt.Errorf("rule %q: a %s rule must state a reason", r.Name, r.Effect)
		}
	}
	for _, list := range [][]string{r.Match.Agents, r.Match.Tools, r.Match.Operations} {
		for _, v := range list {
			if v != "*" && !identRe.MatchString(v) {
				return fmt.Errorf("rule %q: invalid match value %q", r.Name, v)
			}
		}
	}
	for _, c := range append(append([]Condition{}, r.When.All...), r.When.Any...) {
		if err := c.validate(); err != nil {
			return fmt.Errorf("rule %q: %w", r.Name, err)
		}
	}

	switch r.Effect {
	case EffectRequireApproval:
		if r.Approval == nil {
			return fmt.Errorf("rule %q: require_approval needs an approval block", r.Name)
		}
		if _, err := r.Approval.toRequirement(); err != nil {
			return fmt.Errorf("rule %q: %w", r.Name, err)
		}
	case EffectAllowWithObligations:
		if len(r.Obligations) == 0 {
			return fmt.Errorf("rule %q: allow_with_obligations needs at least one obligation", r.Name)
		}
	}
	if r.Effect != EffectRequireApproval && r.Approval != nil {
		return fmt.Errorf("rule %q: only require_approval may carry an approval block", r.Name)
	}
	if r.Effect == EffectDeny && len(r.Obligations) > 0 {
		// Mirrors the Decision invariant: a refusal that carries instructions
		// invites a caller to apply them and proceed.
		return fmt.Errorf("rule %q: a deny rule must not carry obligations", r.Name)
	}
	for i, o := range r.Obligations {
		if err := o.validate(); err != nil {
			return fmt.Errorf("rule %q obligation[%d]: %w", r.Name, i, err)
		}
	}
	return nil
}

func (c Condition) validate() error {
	// resolveField is the single source of truth for which fields exist,
	// including the open-ended params.* namespace. Duplicating the check here
	// would let validation and compilation drift apart.
	if _, _, err := resolveField(c.Field); err != nil {
		return fmt.Errorf("%w (see docs/policy-engine.md for the supported set)", err)
	}
	switch c.Op {
	case OpEq, OpNe, OpGt, OpGte, OpLt, OpLte, OpIn, OpContains, OpIntersects:
	default:
		return fmt.Errorf("unknown operator %q", c.Op)
	}
	if c.Value == nil {
		return fmt.Errorf("condition on %q has no value", c.Field)
	}
	return nil
}

func (o ObligationSpec) validate() error {
	if len(o.Redact) == 0 && o.Constrain == nil {
		return fmt.Errorf("obligation does nothing")
	}
	if len(o.Redact) > 0 && o.Constrain != nil {
		return fmt.Errorf("obligation must be either redact or constrain, not both")
	}
	if o.Constrain != nil {
		if strings.TrimSpace(o.Constrain.Field) == "" {
			return fmt.Errorf("constrain obligation needs a field")
		}
		if o.Constrain.Max < 0 {
			return fmt.Errorf("constrain obligation max must not be negative")
		}
	}
	for _, p := range o.Redact {
		if strings.TrimSpace(p) == "" {
			return fmt.Errorf("redact path is empty")
		}
	}
	return nil
}

// toObligations converts a rule's YAML obligations into domain obligations.
func (r Rule) toObligations() ([]decision.Obligation, error) {
	out := make([]decision.Obligation, 0, len(r.Obligations)+1)
	for _, o := range r.Obligations {
		var d decision.Obligation
		switch {
		case len(o.Redact) > 0:
			d = decision.Obligation{Kind: decision.ObligationRedact, Paths: o.Redact, Reason: o.Reason}
		case o.Constrain != nil:
			d = decision.Obligation{
				Kind:   decision.ObligationConstrainParameter,
				Path:   o.Constrain.Field,
				Max:    o.Constrain.Max,
				Reason: o.Reason,
			}
		}
		if d.Reason == "" {
			d.Reason = r.Reason
		}
		if err := d.Validate(); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	if r.Effect == EffectRequireApproval && r.Approval != nil {
		req, err := r.Approval.toRequirement()
		if err != nil {
			return nil, err
		}
		o := decision.Obligation{
			Kind:     decision.ObligationRequireApproval,
			Approval: &req,
			Reason:   r.Reason,
		}
		if err := o.Validate(); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, nil
}

func (a Approval) toRequirement() (decision.ApprovalRequirement, error) {
	d, err := time.ParseDuration(a.Timeout)
	if err != nil {
		return decision.ApprovalRequirement{}, fmt.Errorf("invalid approval timeout %q: %w", a.Timeout, err)
	}
	// on_timeout defaults to deny and cannot be anything else. Making the
	// default explicit here means an author who omits it still gets the safe
	// behaviour rather than a validation error they might "fix" the wrong way.
	ot := a.OnTimeout
	if ot == "" {
		ot = string(decision.OnTimeoutDeny)
	}
	req := decision.ApprovalRequirement{
		Approvers:     a.Approvers,
		Channel:       a.Channel,
		Timeout:       d,
		OnTimeout:     decision.OnTimeout(ot),
		RequireReauth: a.RequireReauth,
	}
	if err := req.Validate(); err != nil {
		return decision.ApprovalRequirement{}, err
	}
	return req, nil
}

// sortedRules returns the pack's rules in deterministic evaluation order:
// priority ascending, then effect severity descending, then name.
//
// The ordering is total so that two engines built from the same bundle always
// resolve a conflict the same way.
func sortedRules(rules []Rule) []Rule {
	out := append([]Rule(nil), rules...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority < out[j].Priority
		}
		if s1, s2 := out[i].Effect.severity(), out[j].Effect.severity(); s1 != s2 {
			return s1 > s2
		}
		return out[i].Name < out[j].Name
	})
	return out
}
