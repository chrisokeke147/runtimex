// Package approvals turns a REQUIRE_APPROVAL verdict into a real out-of-band
// approval loop.
//
// The PDP produces the verdict and its terms — who must approve, on which
// channel, with what timeout — and records the approval once it exists. What was
// missing is the middle: dispatching the request to a human and turning their
// response into the recorded approval that flips a re-evaluation to ALLOW. This
// package is that middle.
//
// # Channel-agnostic by construction
//
// RuntimeX core knows nothing about WhatsApp, Slack, or email. A Channel is an
// interface; the verdict names one by string, and this package looks it up. The
// concrete channels live in internal/adapters, outside the enforcement core, so
// adding a delivery mechanism never touches the decision path. This is a
// deliberate architectural boundary: the thing that decides must not depend on
// the thing that notifies.
//
// # Security properties
//
//   - An approval is recorded against the tenant and the parameter hash, never
//     the action in the abstract. Approving one payload cannot authorize a
//     different one — the same binding the PDP already relies on.
//   - The Manager records an approval only for a request it actually issued and
//     that has not expired. A response referencing an unknown or stale request
//     is rejected, so a stray or replayed callback cannot manufacture consent.
//   - Timeouts deny by omission: an unanswered request is simply never recorded,
//     so re-evaluation still sees no approval. There is no "approve on timeout"
//     path, matching the OnTimeoutDeny invariant in the decision model.
//   - The Manager verifies the responder is authorized for the request before
//     recording anything; who counts as authorized is the channel's to attest
//     (an OTP the subject alone holds, a signed Slack action), and the Manager
//     requires that attestation.
package approvals
