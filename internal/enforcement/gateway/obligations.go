package gateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/runtimex/runtimex/internal/core/actioncontract"
)

// paramPrefix is stripped from obligation paths before they are applied to the
// parameter document. Policy authors write "params.account_number"; the
// document itself is rooted at the parameters.
const paramPrefix = "params."

// decodeParams parses a contract's parameters into a mutable map.
//
// Numbers are decoded with json.Number so a capped amount is compared and
// re-encoded without a lossy float round trip — the same discipline the
// parameter hash and the policy compiler follow.
func decodeParams(ac actioncontract.ActionContract) (map[string]any, error) {
	raw := ac.Parameters.Raw()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("gateway: cannot decode parameters: %w", err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("gateway: parameters are not an object")
	}
	return m, nil
}

// splitPath turns an obligation path into map keys, stripping the params root.
func splitPath(path string) []string {
	path = strings.TrimPrefix(path, paramPrefix)
	if path == "" {
		return nil
	}
	return strings.Split(path, ".")
}

// deleteParam removes the value at a dotted path. A path that does not exist is
// a no-op: redacting an absent field is success, not failure.
func deleteParam(m map[string]any, path string) {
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

// capParam caps a numeric parameter at max. A missing field is a no-op; a
// present but non-numeric field is an error, because a constraint that silently
// does nothing is a control that only appears to exist.
func capParam(m map[string]any, path string, max int64) error {
	segs := splitPath(path)
	if len(segs) == 0 {
		return fmt.Errorf("gateway: constrain obligation has an empty path")
	}
	cur := m
	for _, s := range segs[:len(segs)-1] {
		next, ok := cur[s].(map[string]any)
		if !ok {
			return nil // parent path absent: nothing to cap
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
		return fmt.Errorf("gateway: cannot cap %q: value is %T, not a number", path, val)
	}
	i, err := num.Int64()
	if err != nil {
		return fmt.Errorf("gateway: cannot cap %q: %w", path, err)
	}
	if i > max {
		cur[key] = json.Number(fmt.Sprintf("%d", max))
	}
	return nil
}

// rebuildContract returns a copy of ac carrying the transformed parameters.
//
// The contract ID, nonce, expiry, principal, and context are preserved, so the
// forwarded contract is still recognisably the one that was authorized (its ID
// matches the decision's ContractID). Only the parameters and their hash change,
// which is exactly what an obligation is meant to do.
func rebuildContract(ac actioncontract.ActionContract, params map[string]any) (actioncontract.ActionContract, error) {
	b, err := json.Marshal(params)
	if err != nil {
		return actioncontract.ActionContract{}, fmt.Errorf("gateway: cannot encode transformed parameters: %w", err)
	}
	p, err := actioncontract.ParametersFromJSON(b)
	if err != nil {
		return actioncontract.ActionContract{}, err
	}
	h, err := p.Hash()
	if err != nil {
		return actioncontract.ActionContract{}, err
	}
	forwarded := ac
	forwarded.Parameters = p
	forwarded.ParametersHash = h
	return forwarded, nil
}
