# Decision Evidence

Status: **implemented** (`internal/enforcement/evidence`, `runtimex verify`).

## Why this is a product, not a log

Given a RuntimeX decision, an enterprise must be able to answer:

> Who authorized this AI action, under what policy, with what constraints, and
> can we prove the record was not altered?

A log file answers the first three. It does not answer the fourth, and the
fourth is the one that matters in a dispute, an audit, or an incident.

## The record

Every decision produces one record carrying WHO, WHAT, WHY, WHEN, WHERE, RESULT
and PROOF.

| Group | Fields |
|---|---|
| WHO | tenant, agent id/name/version, subject id, **verified** subject role, assertion source |
| WHAT | tool, operation, resource, `parameters_hash` |
| WHY | verdict, risk score and band, reason codes, policy reference, obligation kinds |
| WHEN | decided_at, contract expiry, nonce |
| WHERE | environment, destination |
| PROOF | policy bundle digest, engine version, sequence, prev_hash, hash |

Two things are deliberately absent:

- **Parameter values.** Only the hash is recorded, so shipping evidence to a
  control plane cannot leak content.
- **Unverified roles.** A role is written only when RuntimeX established it.
  Persisting an agent-claimed role beside a verified one would make the evidence
  ambiguous about which is which — the claimed subject *id* is still recorded
  for audit, alongside `assertion_source: unverified`.

## The chain

Each record carries its position in a **per-tenant** chain and the hash of the
record before it:

```
hash(n) = SHA256( canonical_encoding(record n, including prev_hash = hash(n-1)) )
```

The first record's `prev_hash` is a fixed genesis constant, not empty. That
matters: an attacker cannot delete records 1..n and present record n+1 as the
start of the chain, because its `prev_hash` would have to equal that constant.

Chains are per tenant so that one tenant's volume cannot affect another's
verifiability, and so a tenant can be handed its own chain without exposing
anyone else's.

### Canonical encoding

The hash covers a hand-rolled, length-prefixed encoding rather than JSON
marshalling, because the hash must not depend on a library's field ordering,
escaping choices, or version.

Length prefixes stop adjacent fields being rearranged into a collision: without
them, tenant `ab` + agent `c` and tenant `a` + agent `bc` would hash
identically.

## Durability ordering

The record is written **and fsync'd before** a permitting verdict is returned.

A caller that executes only on a permitting verdict therefore cannot execute an
action whose evidence was lost to a crash. Evidence written afterwards is
evidence a crash can lose exactly when it matters most.

The writer is append-only. There is no update and no delete.

## Refusing a broken chain

`evidence.Open` replays and verifies the whole log at startup and **refuses to
append to a broken chain**. A writer that extended a damaged chain would produce
records that look valid going forward while concealing the break.

## Independent verification

```bash
./bin/runtimex verify -evidence runtimex-evidence.log
```

```
tenant ten_try          records 4      head 28ff24995ea22459
OK: 4 record(s) across 1 tenant(s); every hash and link verified
```

The verifier **reimplements the canonical encoding**. It does not call the
writer's hashing code.

That is the entire point. If the verifier shared the writer's implementation, a
bug or a backdoor in that code would be invisible — the writer would simply
agree with itself. A test (`TestVerifierAgreesWithWriterOnRealRecords`) asserts
the two independent implementations agree on real records; if they ever diverge,
that is precisely the signal an independent verifier exists to produce.

Verification checks three things separately, because each catches a different
attack:

| Check | Catches |
|---|---|
| Record hash recomputation | Alteration of any field |
| `prev_hash` linkage | Reordering, substitution |
| Sequence continuity | Deletion, insertion, truncation |

All six are covered by test: altered verdict, altered parameter hash, altered
risk score, altered reason codes, removed record, forged head.

## External anchoring

The chain above is tamper-*evident*: altering a record breaks every hash after
it. But a party who controls the log file for its whole life can rewrite every
record and recompute every hash, and the internal check passes. Anchoring closes
that gap.

`runtimex anchor` computes, per tenant, the chain head and a domain-separated
**Merkle root** over the record hashes, and publishes them to a separate sink
(`FileAnchorer` now; S3 Object Lock or an external timestamping service in
production). Run it periodically.

`runtimex verify -anchors <file>` then confirms the chain still matches what was
externally committed. A later rewrite of the evidence log — even a full,
internally-consistent one that passes the ordinary chain check — no longer
reproduces the anchored head and root, and the mismatch is reported. Truncation
below an anchored sequence is caught the same way.

The guarantee is only as strong as the sink: an anchor file on a host the
attacker already controls buys little. The value is in shipping the anchor
somewhere the operator cannot quietly rewrite. The mechanism, format, and
verification are identical wherever it lands, and the verifier recomputes the
Merkle root from its own implementation — it does not trust the producer's code.

`TestAnchorCatchesConsistentRewrite` proves the headline property: a from-scratch
rewrite of the whole log, rebuilt so it is internally valid, still fails anchor
verification.

## Signed anchors

Anchoring alone still has one gap: an attacker who controls **both** the evidence
log and the anchor file can rewrite the log, recompute a matching head and Merkle
root, republish the anchor, and the structural check passes. A signature closes
it.

`runtimex keygen` produces an Ed25519 keypair. The private key is a control-plane
secret — it must never be deployed to a data-plane host, because the entire value
of the signature is that the party who can rewrite the evidence log cannot also
produce a valid one. `runtimex anchor -anchor-key <priv> -key-id <id>` signs each
anchor over its canonical, length-prefixed form; `runtimex verify -anchor-key
<pub>` requires every anchor to carry a valid signature under the trusted key.

The signature covers the committed fields (tenant, sequence, count, head, Merkle
root, timestamp) and excludes the signature and key id themselves. As with the
Merkle root, the verifier recomputes the signed bytes from **its own**
implementation, and `TestVerifierSigningBytesMatchLibrary` asserts the two agree
byte for byte — so a bug or backdoor in the producer's encoding cannot hide
behind the producer agreeing with itself. `TestSignedAnchorCatchesFullRewrite`
proves the property live: anchors re-signed with a forged key fail verification
against the real public key.

A verifier that supplies a key rejects an unsigned anchor rather than silently
accepting it, so downgrade-to-unsigned is not a bypass.

## Write-once anchors (S3 Object Lock)

Signing stops an attacker **forging** an anchor, but a local anchor file could
still be **deleted**. `runtimex anchor -s3-bucket …` also writes each batch of
anchors to S3 as one object under Object Lock (COMPLIANCE by default): for the
retention period nobody — not an attacker on the RuntimeX host, not the bucket's
administrators — can alter or delete it. Each upload sets an explicit
retain-until date, a SHA-256 checksum, and `If-None-Match: *`, so it never
overwrites. Objects use the anchor-file format, so an auditor can download them
and run `runtimex verify -anchors` directly.

The layers now stack: the hash chain detects alteration, anchors detect a
consistent rewrite, signatures prevent forged anchors, and Object Lock prevents
deleted ones.

S3 requests are signed with a standard-library SigV4 implementation (no AWS SDK)
that is checked against AWS's published test vectors; the upload path is tested
against a fake S3 that re-verifies every signature from the declared signed
headers. It has not yet been exercised against a live bucket in CI.

## What this does not yet do

- No signature over individual records. Anchors are signed; the per-record chain
  still proves internal consistency and continuity, not per-record authorship.
  Anchor signatures cover the records transitively via the head and Merkle root.
- The evidence log itself is an ordinary file; only the anchors are WORM. A
  deleted log is detectable (the locked anchors no longer match anything) but not
  recoverable — back the log up separately.
