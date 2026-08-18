// Package policy is the RuntimeX Policy Decision Point.
//
// Policy is the authority. This package produces the verdict; the risk engine
// contributes a signal that policies may test, and nothing else in RuntimeX may
// override what a policy decides.
//
// # Two layers
//
// Operators write RXPolicy YAML. RuntimeX compiles it to Cedar and evaluates
// Cedar. The split exists because the two layers are good at different things:
//
//   - Cedar evaluates conditions. It is authorization-specific, fast, and
//     formally analysable, which is what makes "no policy permits a transfer
//     without approval" a provable statement rather than an assertion.
//   - Cedar cannot express obligations or conditional approval, and it has no
//     notion of rule priority — forbid simply beats permit. RuntimeX layers
//     explicit, numeric priority and an obligation resolver on top, so conflict
//     resolution is deterministic and explainable rather than implicit.
//
// Every rule compiles to a Cedar permit policy carrying its RuntimeX effect as
// an annotation. One IsAuthorized call returns every rule that matched, and
// RuntimeX then resolves them by priority. Matching is Cedar's job; deciding
// what a match means is RuntimeX's.
//
// # Security boundary
//
// Compilation is strict by construction:
//
//   - Field references are whitelisted. A rule naming a field RuntimeX does not
//     populate fails to compile, rather than silently never matching. A policy
//     that quietly never fires is worse than no policy, because it looks like
//     coverage.
//   - Every referenced path gets a generated `has` guard. Cedar raises an
//     evaluation error for a missing attribute; without guards, a request that
//     merely omits an optional parameter would error instead of not matching.
//   - Evaluation errors are never treated as non-matches. They fail closed for
//     consequential actions and are reported, because an error means the policy
//     did not actually get to decide.
//   - All interpolated values are escaped and identifiers are validated, so a
//     policy author cannot inject Cedar syntax through a rule name or value.
//
// # Threats addressed
//
//   - Policy bypass: deny-by-default at the capability layer, and an
//     unevaluable policy fails closed rather than open.
//   - Policy tampering: bundles carry a digest over their canonical form and
//     are signed; the evaluator rejects a bundle whose digest does not match.
//   - Unexplainable denial: every verdict names the rule and bundle that
//     produced it.
package policy
