// Package inspect finds secrets and PII in action parameters.
//
// It is the populator for the `classification` field. Without it, the policy
// rules and risk signals that test for detected secrets and personal data can
// never fire — a control that appears to exist and does not. This package makes
// them real.
//
// # Deterministic by design
//
// Every detector is a fixed pattern or a checksum, never a model. Two identical
// payloads always classify identically, which is what makes the result testable
// and a decision reproducible. Patterns are chosen for precision over recall:
// a false positive blocks legitimate traffic, which is how a security control
// gets switched off, so the shipped set favours formats that do not occur by
// accident (structured API-key prefixes, Luhn-valid card numbers) over broad
// heuristics.
//
// # Never retains values
//
// A detector reports a classification and the path it was found at. It never
// returns, logs, or stores the matched value. The whole point of classifying a
// secret is to act on its presence without copying it somewhere new.
//
// # Jurisdiction-specific PII is configuration, not code
//
// National identifiers vary by country and belong in a deployment's own pattern
// set, not in the engine — hardcoding a particular nation's ID formats here
// would also make RuntimeX less general and would violate the customer-neutral
// boundary the CI gates enforce. Detector supports adding custom patterns for
// exactly this.
//
// # Threats addressed
//
//   - Credential / secret leakage: secrets in parameters are detected and
//     classified so policy can deny or redact before the action proceeds.
//   - Data exfiltration: PII in parameters is classified so policy can gate on
//     it (a support agent moving card data, for example).
package inspect
