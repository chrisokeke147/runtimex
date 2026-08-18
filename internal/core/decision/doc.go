// Package decision defines what RuntimeX concluded about an attempted action,
// and why.
//
// A Decision is the product, not a log line. Given one, an enterprise must be
// able to answer: who authorized this AI action, under which policy version,
// with what constraints, and can we prove the record was not altered.
//
// # Security boundary
//
// Policy is the authority. A Decision's Verdict comes from the policy engine
// and nothing else. Risk signals travel on the Decision as explanation and as
// input that policies may test, but a risk score never becomes a verdict on its
// own. This separation exists in the type system: there is no constructor that
// turns a score into a Verdict.
//
// Reason codes are machine-readable and are emitted for every non-allow
// outcome. A denial an operator cannot explain is a denial they will eventually
// disable, so explainability is a reliability property, not a nicety.
//
// # Invariants enforced here
//
//   - A DENY carries no obligations. Obligations modify an action that will
//     proceed; attaching one to a refusal is incoherent and would invite a
//     caller to execute anyway.
//   - ALLOW_WITH_OBLIGATIONS carries at least one obligation, or it is an
//     unqualified allow wearing a stricter-looking label.
//   - REQUIRE_APPROVAL carries an approval requirement describing who must
//     approve and what happens on timeout.
//   - Every verdict other than ALLOW carries at least one reason.
//
// # Threats addressed
//
//   - Policy bypass: a Decision names the exact policy and bundle digest that
//     produced it, so a decision made under a stale or unsigned bundle is
//     detectable after the fact.
//   - Evidence tampering: the hash-chain fields let a verifier recompute the
//     chain independently.
//   - Sensitive-data exposure: a Decision references parameters by hash. Raw
//     parameter values are never part of this type.
//
// This package is pure domain: no I/O, no third-party dependencies.
package decision
