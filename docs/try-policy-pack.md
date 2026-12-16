# TRY Policy Pack — Customer Zero

Status: **implemented** (`policies/packs/try-wallet/pack.yaml`).

TRY is a WhatsApp-based keke-hailing platform whose agent can move money out of
rider and driver wallets. It is RuntimeX customer zero: the first real
deployment, and the reason P0 is validated against money rather than a
benchmark.

## The invariant

**Everything TRY-specific lives in this pack.** No rider, driver, keke, or
currency vocabulary appears anywhere in `internal/core` or
`internal/enforcement`, and CI gate B fails the build if it ever does.

That gate is what keeps RuntimeX a platform instead of a bespoke tool for one
company. If it holds, customer two is a new pack. If it breaks, customer two is
a rewrite.

The one exception is `cmd/runtimex/serve.go`, which can seed the scenario for
development via `-seed try-wallet`. It is a bootstrap convenience, opt-in, and
outside the engine.

## The rules

| Priority | Rule | Effect |
|---|---|---|
| 1 | `identity-must-be-server-asserted` | deny |
| 2 | `no-secrets-in-irreversible-actions` (core pack) | deny |
| 5 | `wallet-absolute-ceiling` | deny |
| 10 | `rider-no-withdrawal` | deny |
| 15 | `untrusted-content-gates-sensitive-actions` (core pack) | require_approval |
| 20 | `driver-withdrawal-requires-approval` (withdraw and transfer) | require_approval |
| 30 | `approved-withdrawal-constraints` (withdraw and transfer) | allow_with_obligations |

### Identity anchoring, enforced rather than assumed

Highest priority. If RuntimeX did not itself establish who the subject is, no
action proceeds.

The original GuardAgent design resolved the phone number to a TRY profile before
the LLM saw the text. RuntimeX keeps that shape — the role comes from a
server-side directory lookup, and the agent supplies only a subject id — and
adds a rule that makes the invariant machine-checked. A future refactor that
breaks identity binding fails loudly instead of quietly permitting everything.

### Capability denial, not keyword matching

The GuardAgent design blocked riders on the words "withdraw", "payout", "send
money" and "transfer".

That control fails on Pidgin, Yoruba, Hausa, Igbo, code-switching, misspelling,
speech-to-text error, and trivial paraphrase — while also falsely blocking
benign messages ("how do I withdraw my complaint?"). Over-blocking is how a
security product gets turned off.

`rider-no-withdrawal` denies the *operation*. It works regardless of how the
intent was phrased, in any language, and it works identically when the agent is
fully hijacked. Keyword lists remain useful as a risk signal and an
early-warning metric; they are not the enforcement mechanism.

### A ceiling no approval can lift

`wallet-absolute-ceiling` sits at priority 5, above the approval rule. Past that
amount the answer is no, not "ask someone".

An approval gate alone would let a socially-engineered or coerced driver approve
an arbitrarily large transfer. Approval is a control against *mistaken* and
*hijacked* actions; it is not a control against a compromised human.

### Transfers are gated like withdrawals

A driver `transfer` moves money out of the wallet as irreversibly as a
`withdraw`, so both operations share the approval rule and the post-approval
constraints. Earlier versions of the pack gated only `withdraw`, which left
`transfer` as an ungated route round the approval in a clean session.
`TestDriverTransferRequiresApproval` pins this.

### Approval keyed to the payload

`driver-withdrawal-requires-approval` tests `approval.granted`, which RuntimeX
derives from an approval recorded against the **parameter hash** — never from
anything the caller says.

Approving a ₦10,000 withdrawal therefore covers exactly that payload. It cannot
be replayed onto ₦490,000. `TestApprovalDoesNotTransferToDifferentParameters`
pins this.

`on_timeout: deny`, because a timeout that grants permission converts the gate
into a delay and an attacker only has to wait.

### Constraints survive approval

`approved-withdrawal-constraints` still caps the amount and still redacts the
destination account from what RuntimeX forwards and records. Approval is
permission to proceed, not permission to proceed unbounded.

## The WhatsApp channel is an adapter, not a primitive

The pack names `channel: whatsapp`. RuntimeX core knows nothing about WhatsApp —
the channel is a lookup key for a delivery adapter. TRY's existing OTP service
satisfies the approval and returns evidence; another customer names `slack` or
`webhook` in the same field.

Delivery adapters are not implemented in P0. The `REQUIRE_APPROVAL` verdict, its
terms, and its recording all work; carrying the prompt to a human is the
caller's job today.

## Running it

```bash
./bin/runtimex serve -seed try-wallet
bash scripts/demo.sh
```

The demo drives the real binary over HTTP through every rule above, then
verifies the evidence chain with a separate command and demonstrates tamper
detection. No security decision in it is mocked.

## Corpus gap

The multilingual adversarial corpus — Pidgin, Yoruba, Hausa, Igbo, English
code-switching, and ASR-mangled voice-note transcripts — is **not yet built**.

It is a genuine asset no competitor has, and it matters most for the risk-signal
layer rather than the enforcement layer: capability denial already survives
paraphrase. It belongs with the semantic detection work, not before it.
