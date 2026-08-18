package tool

import "fmt"

// Sensitivity is the declared blast radius of an operation.
//
// It is ordered, and the ordering is load-bearing: policies express thresholds
// such as "at least High", so adding a value in the middle changes the meaning
// of existing policies. Append only.
type Sensitivity uint8

const (
	SensitivityUnspecified Sensitivity = iota
	SensitivityLow                     // read-only, non-sensitive data
	SensitivityMedium                  // writes with limited scope, or reads of internal data
	SensitivityHigh                    // sensitive data, external sends, broad writes
	SensitivityCritical                // money movement, credential access, destructive operations
)

var sensitivityNames = map[Sensitivity]string{
	SensitivityUnspecified: "unspecified",
	SensitivityLow:         "low",
	SensitivityMedium:      "medium",
	SensitivityHigh:        "high",
	SensitivityCritical:    "critical",
}

func (s Sensitivity) String() string {
	if n, ok := sensitivityNames[s]; ok {
		return n
	}
	return fmt.Sprintf("sensitivity(%d)", uint8(s))
}

// Valid reports whether s is a known, usable sensitivity.
//
// SensitivityUnspecified is not valid: a tool that never declared its
// sensitivity must not be authorizable, because the safe default cannot be
// guessed from the tool's name.
func (s Sensitivity) Valid() bool {
	return s >= SensitivityLow && s <= SensitivityCritical
}

// ParseSensitivity converts a policy-pack string into a Sensitivity.
func ParseSensitivity(s string) (Sensitivity, error) {
	for k, v := range sensitivityNames {
		if v == s && k.Valid() {
			return k, nil
		}
	}
	return SensitivityUnspecified, fmt.Errorf("tool: unknown sensitivity %q", s)
}

// Reversibility describes whether an executed operation can be undone.
//
// This is the field that selects failure behaviour when RuntimeX cannot reach a
// decision, so it is a security control and not documentation.
type Reversibility uint8

const (
	ReversibilityUnspecified Reversibility = iota

	// ReversibilityReversible: the caller can fully undo the effect, or there
	// was no effect (reads).
	ReversibilityReversible

	// ReversibilityCompensable: the effect cannot be undone, but a defined
	// compensating action exists (a refund for a charge, a restore for a
	// soft delete).
	ReversibilityCompensable

	// ReversibilityIrreversible: once executed, the effect is permanent. A sent
	// wire, a disclosed secret, a hard delete. These are the actions RuntimeX
	// exists to gate.
	ReversibilityIrreversible
)

var reversibilityNames = map[Reversibility]string{
	ReversibilityUnspecified:  "unspecified",
	ReversibilityReversible:   "reversible",
	ReversibilityCompensable:  "compensable",
	ReversibilityIrreversible: "irreversible",
}

func (r Reversibility) String() string {
	if n, ok := reversibilityNames[r]; ok {
		return n
	}
	return fmt.Sprintf("reversibility(%d)", uint8(r))
}

// Valid reports whether r is a known, usable reversibility.
func (r Reversibility) Valid() bool {
	return r >= ReversibilityReversible && r <= ReversibilityIrreversible
}

// ParseReversibility converts a policy-pack string into a Reversibility.
func ParseReversibility(s string) (Reversibility, error) {
	for k, v := range reversibilityNames {
		if v == s && k.Valid() {
			return k, nil
		}
	}
	return ReversibilityUnspecified, fmt.Errorf("tool: unknown reversibility %q", s)
}
