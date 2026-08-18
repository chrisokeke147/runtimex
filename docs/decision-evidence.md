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

## What this does not yet do

- No external anchoring. A party who controls the file for its whole lifetime
  could rewrite every record and recompute every hash. Defeating that needs a
  root published somewhere they do not control — daily Merkle roots to S3 Object
  Lock, which is the next increment.
- No signature over records. The chain proves internal consistency, not
  authorship.
- No WORM storage. The log is an ordinary file with ordinary permissions.

Stated plainly because a tamper-*evident* chain is not a tamper-*proof* one, and
the difference is exactly what an auditor will ask about.
