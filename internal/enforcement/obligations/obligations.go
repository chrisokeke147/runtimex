// Package obligations applies a decision's obligations to a parameter document.
//
// It is the single implementation shared by every enforcement path — the
// gateway's /v1/execute and the MCP proxy — so an obligation means exactly the
// same thing wherever an action is executed. Two copies of a security control
// eventually diverge; one cannot.
package obligations

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/chrisokeke147/runtimex/internal/core/decision"
)

// ParamPrefix is stripped from obligation paths before they are applied. Policy
// authors write "params.account_number"; the document is rooted at the
// parameters.
const ParamPrefix = "params."

// Decode parses a parameter document into a mutable map. Numbers decode as
// json.Number so a capped amount is compared and re-encoded without a lossy
// float round trip — the same discipline as the parameter hash.
func Decode(raw []byte) (map[string]any, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return map[string]any{}, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("obligations: cannot decode parameters: %w", err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("obligations: parameters are not an object")
	}
	return m, nil
}

// Apply enforces obligations on params in place. An obligation that cannot be
// applied is an error, never a warning: proceeding would execute a stronger
// action than was authorized.
func Apply(params map[string]any, obs []decision.Obligation) error {
	for _, o := range obs {
		switch o.Kind {
		case decision.ObligationRedact:
			for _, p := range o.Paths {
				Redact(params, p)
			}
		case decision.ObligationConstrainParameter:
			if err := Cap(params, o.Path, o.Max); err != nil {
				return err
			}
		case decision.ObligationRequireApproval:
			// Never on a permitting decision; guarded for safety.
			return errors.New("obligations: approval obligation on a permitting decision")
		default:
			return fmt.Errorf("obligations: unknown obligation kind %q", o.Kind)
		}
	}
	return nil
}

func splitPath(path string) []string {
	path = strings.TrimPrefix(path, ParamPrefix)
	if path == "" {
		return nil
	}
	return strings.Split(path, ".")
}

// Redact removes the value at a dotted path. An absent path is success:
// redacting a field that is not there leaves nothing to leak.
func Redact(m map[string]any, path string) {
	segs := splitPath(path)
	if len(segs) == 0 {
		return
	}
	cur := m
	for _, s := range segs[:len(segs)-1] {
		next, ok := cur[s].(map[string]any)
		if !ok {
			return
		}
		cur = next
	}
	delete(cur, segs[len(segs)-1])
}

// Cap caps a numeric parameter at max. A missing field is a no-op; a present
// but non-numeric field is an error, because a constraint that silently does
// nothing is a control that only appears to exist.
func Cap(m map[string]any, path string, max int64) error {
	segs := splitPath(path)
	if len(segs) == 0 {
		return errors.New("obligations: constrain obligation has an empty path")
	}
	cur := m
	for _, s := range segs[:len(segs)-1] {
		next, ok := cur[s].(map[string]any)
		if !ok {
			return nil // parent absent: nothing to cap
		}
		cur = next
	}
	key := segs[len(segs)-1]
	val, present := cur[key]
	if !present {
		return nil
	}
	num, ok := val.(json.Number)
	if !ok {
		return fmt.Errorf("obligations: cannot cap %q: value is %T, not a number", path, val)
	}
	i, err := num.Int64()
	if err != nil {
		return fmt.Errorf("obligations: cannot cap %q: %w", path, err)
	}
	if i > max {
		cur[key] = json.Number(fmt.Sprintf("%d", max))
	}
	return nil
}
