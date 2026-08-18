package policy

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// fieldMapping is the whitelist of RXPolicy field paths and their Cedar
// context attributes.
//
// A whitelist rather than free-form paths: a rule referencing a field RuntimeX
// does not populate must fail to compile. If it merely never matched, the
// author would see a green deploy and believe a control was in force.
//
// The one open-ended case, params.*, is caller data and is resolved by
// resolveField rather than listed here.
var fieldMapping = map[string]string{
	"agent.name":                "agent_name",
	"agent.version":             "agent_version",
	"subject.role":              "subject_role",
	"subject.id":                "subject_id",
	"subject.assertion_source":  "assertion_source",
	"tool.name":                 "tool_name",
	"tool.operation":            "operation",
	"tool.sensitivity":          "tool_sensitivity",
	"tool.reversibility":        "tool_reversibility",
	"action.qualified":          "action_qualified",
	"context.untrusted_content": "untrusted_content",
	"context.environment":       "environment",
	"context.source_kinds":      "source_kinds",
	"destination":               "destination",
	"risk.score":                "risk_score",
	"classification":            "data_classification",
	"approval.granted":          "approval_granted",
}

const paramsPrefix = "params."

// SupportedFields lists the whitelisted field paths, for error messages and
// documentation generation.
func SupportedFields() []string {
	out := make([]string, 0, len(fieldMapping)+1)
	for f := range fieldMapping {
		out = append(out, f)
	}
	out = append(out, paramsPrefix+"<path>")
	sort.Strings(out)
	return out
}

// validParamSegment restricts params path segments to plain identifiers, so a
// path cannot inject Cedar syntax into the generated policy.
func validParamSegment(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '_':
		case r >= '0' && r <= '9':
			if i == 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// resolveField converts an RXPolicy field path into a Cedar expression and the
// chain of `has` guards needed to evaluate it safely.
//
// This is the single source of truth for which fields exist; validation and
// compilation both go through it so the two cannot drift apart.
func resolveField(field string) (expr string, guards []string, err error) {
	if strings.HasPrefix(field, paramsPrefix) {
		rest := strings.TrimPrefix(field, paramsPrefix)
		segs := strings.Split(rest, ".")
		for _, s := range segs {
			if !validParamSegment(s) {
				return "", nil, fmt.Errorf("invalid parameter path %q", field)
			}
		}
		expr = "context.params"
		guards = append(guards, "context has params")
		for _, s := range segs {
			guards = append(guards, expr+" has "+s)
			expr = expr + "." + s
		}
		return expr, guards, nil
	}
	attr, ok := fieldMapping[field]
	if !ok {
		return "", nil, fmt.Errorf("unknown field %q", field)
	}
	return "context." + attr, []string{"context has " + attr}, nil
}

// quoteString renders a Cedar string literal.
//
// Escaping here is what stops a policy value from closing the literal and
// injecting syntax into the generated policy.
func quoteString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&b, `\u{%x}`, r)
				continue
			}
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// literal renders a YAML-decoded value as a Cedar literal.
//
// Only integers, strings, and booleans are supported. Floating point is
// deliberately rejected: Cedar compares decimals through methods rather than
// operators, and a silently-wrong numeric comparison inside an authorization
// decision is not a trade worth making. Money belongs in minor units.
func literal(v any) (string, error) {
	switch t := v.(type) {
	case string:
		return quoteString(t), nil
	case bool:
		return strconv.FormatBool(t), nil
	case int:
		return strconv.Itoa(t), nil
	case int64:
		return strconv.FormatInt(t, 10), nil
	case uint64:
		return strconv.FormatUint(t, 10), nil
	case float64:
		if t != float64(int64(t)) {
			return "", fmt.Errorf("non-integer number %v is not supported in policy conditions; use minor units", t)
		}
		return strconv.FormatInt(int64(t), 10), nil
	default:
		return "", fmt.Errorf("unsupported value type %T", v)
	}
}

func literalList(v any) (string, error) {
	items, ok := v.([]any)
	if !ok {
		return "", fmt.Errorf("expected a list, got %T", v)
	}
	if len(items) == 0 {
		return "", fmt.Errorf("list must not be empty")
	}
	parts := make([]string, 0, len(items))
	for _, it := range items {
		l, err := literal(it)
		if err != nil {
			return "", err
		}
		parts = append(parts, l)
	}
	return "[" + strings.Join(parts, ", ") + "]", nil
}

var cedarOps = map[Op]string{
	OpEq: "==", OpNe: "!=", OpGt: ">", OpGte: ">=", OpLt: "<", OpLte: "<=",
}

// compileCondition renders one condition, guards included.
func compileCondition(c Condition) (string, error) {
	expr, guards, err := resolveField(c.Field)
	if err != nil {
		return "", err
	}

	var test string
	switch c.Op {
	case OpEq, OpNe, OpGt, OpGte, OpLt, OpLte:
		lit, err := literal(c.Value)
		if err != nil {
			return "", fmt.Errorf("condition on %q: %w", c.Field, err)
		}
		test = fmt.Sprintf("%s %s %s", expr, cedarOps[c.Op], lit)
	case OpIn:
		list, err := literalList(c.Value)
		if err != nil {
			return "", fmt.Errorf("condition on %q: %w", c.Field, err)
		}
		test = fmt.Sprintf("%s.contains(%s)", list, expr)
	case OpContains:
		lit, err := literal(c.Value)
		if err != nil {
			return "", fmt.Errorf("condition on %q: %w", c.Field, err)
		}
		test = fmt.Sprintf("%s.contains(%s)", expr, lit)
	case OpIntersects:
		list, err := literalList(c.Value)
		if err != nil {
			return "", fmt.Errorf("condition on %q: %w", c.Field, err)
		}
		test = fmt.Sprintf("%s.containsAny(%s)", expr, list)
	default:
		return "", fmt.Errorf("unknown operator %q", c.Op)
	}

	// Guards come first and short-circuit, so a missing attribute means "this
	// rule does not match" rather than an evaluation error.
	all := append(append([]string{}, guards...), test)
	return "(" + strings.Join(all, " && ") + ")", nil
}

// matchClause renders the agent/tool/operation narrowing.
//
// Agent and action matching live in the condition body rather than the Cedar
// scope because Cedar's scope does not accept a set of principals, and using
// one mechanism for all three keeps generated policies uniform and easy to read
// against the rule that produced them.
func matchClause(m Match) (string, error) {
	var parts []string

	add := func(values []string, field string) error {
		if len(values) == 0 {
			return nil
		}
		for _, v := range values {
			if v == "*" {
				return nil // an explicit wildcard disables narrowing entirely
			}
		}
		expr, guards, err := resolveField(field)
		if err != nil {
			return err
		}
		lits := make([]string, 0, len(values))
		for _, v := range values {
			lits = append(lits, quoteString(v))
		}
		clause := fmt.Sprintf("[%s].contains(%s)", strings.Join(lits, ", "), expr)
		all := append(append([]string{}, guards...), clause)
		parts = append(parts, "("+strings.Join(all, " && ")+")")
		return nil
	}

	if err := add(m.Agents, "agent.name"); err != nil {
		return "", err
	}
	if err := add(m.Tools, "tool.name"); err != nil {
		return "", err
	}
	if err := add(m.Operations, "tool.operation"); err != nil {
		return "", err
	}
	if len(parts) == 0 {
		return "", nil
	}
	return strings.Join(parts, " && "), nil
}

const condJoin = " &&\n  "

// compileBody renders a rule's match and when clauses: everything that decides
// whether the rule fires, and nothing identifying which rule it is.
//
// Shadow detection compares bodies, so two rules testing the same thing are
// recognised as duplicates even though their names differ.
func compileBody(r Rule) (string, error) {
	var conds []string

	mc, err := matchClause(r.Match)
	if err != nil {
		return "", fmt.Errorf("rule %q: %w", r.Name, err)
	}
	if mc != "" {
		conds = append(conds, mc)
	}

	for _, c := range r.When.All {
		cc, err := compileCondition(c)
		if err != nil {
			return "", fmt.Errorf("rule %q: %w", r.Name, err)
		}
		conds = append(conds, cc)
	}
	if len(r.When.Any) > 0 {
		anyParts := make([]string, 0, len(r.When.Any))
		for _, c := range r.When.Any {
			cc, err := compileCondition(c)
			if err != nil {
				return "", fmt.Errorf("rule %q: %w", r.Name, err)
			}
			anyParts = append(anyParts, cc)
		}
		conds = append(conds, "("+strings.Join(anyParts, " || ")+")")
	}
	return strings.Join(conds, condJoin), nil
}

// CompileRule renders a single rule as Cedar source.
//
// The output is deliberately readable: `runtimex policy compile` prints it, and
// an auditor comparing generated Cedar against the YAML that produced it is a
// meaningful review step.
func CompileRule(r Rule) (string, error) {
	body, err := compileBody(r)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	fmt.Fprintf(&b, "@rule(%s)\n", quoteString(r.Name))
	fmt.Fprintf(&b, "@effect(%s)\n", quoteString(string(r.Effect)))
	fmt.Fprintf(&b, "@priority(%s)\n", quoteString(strconv.Itoa(r.Priority)))
	// Every rule is a permit. RuntimeX reads the matched set from the
	// diagnostic and applies its own effect semantics; using Cedar's forbid
	// would collapse four RuntimeX effects into Cedar's two and lose the
	// explicit priority ordering that makes conflicts explainable.
	b.WriteString("permit (\n  principal,\n  action,\n  resource\n)")
	if body != "" {
		b.WriteString(" when {\n  ")
		b.WriteString(body)
		b.WriteString("\n}")
	}
	b.WriteString(";\n")
	return b.String(), nil
}
