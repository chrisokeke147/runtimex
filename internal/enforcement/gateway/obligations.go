package gateway

import (
	"encoding/json"
	"fmt"

	"github.com/chrisokeke147/runtimex/internal/core/actioncontract"
)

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
