# Configuration and provisioning

This is the operator's checklist: every key, secret, and setting RuntimeX needs
from you, where each one goes, and how to create it. RuntimeX never ships with
production credentials, and none of the values below belong in source control.

> The dev scenario (`serve -seed try-wallet`) uses fixed, printed credentials so
> nobody mistakes them for real ones. Never use `-seed` in production.

## 1. Secrets and keys you create

| What | Create it with | Where it lives | Required? |
|---|---|---|---|
| **Agent API keys** (data plane) | `runtimex admin key create …` — RuntimeX generates it and shows it **once** | Your agent's secret store; RuntimeX keeps only the SHA-256 digest | Yes, one per agent |
| **Operator keys** (control plane) | `runtimex admin key create … -class control_plane` | Your operators' secret store | Only when control-plane endpoints are used |
| **Downstream tool secrets** (e.g. the wallet/payment API token) | Issued by that provider | Enrolled into RuntimeX with `admin secret enroll`, then **removed from every agent** | For each tool you want *enforced* rather than advised on |
| **Approval-code key** `RUNTIMEX_APPROVAL_CODE_KEY` | `openssl rand -hex 32` | Environment of `runtimex serve` | Needed for in-flight approvals to survive a restart |
| **Anchor signing keypair** | `runtimex keygen -priv anchor.priv -pub anchor.pub` | Private key: control plane / offline only. Public key: every verifier | Recommended for evidence you hand to an auditor |
| **Twilio credentials** | Twilio console | Environment of `runtimex serve` | Only for WhatsApp approvals |

## 2. `runtimex serve` settings

| Flag / variable | Purpose | Default |
|---|---|---|
| `-addr` | Listen address | `127.0.0.1:8080` |
| `-db FILE` | SQLite file for durable state (keys, subjects, tools, grants, secrets, approvals) | in-memory, lost on restart |
| `-evidence FILE` | Hash-chained decision evidence log | `runtimex-evidence.log` |
| `-packs DIR` | Policy packs to load | `policies` |
| `-redis ADDR` | Shared replay cache **and** session-taint store across multiple instances | in-process (single instance) |
| `-taint-fail-open` | With `-redis`: treat an unreachable taint store as clean | off — an unreachable store counts as tainted, so sensitive actions need approval |
| `RUNTIMEX_WHATSAPP_ACCOUNT_SID` | Twilio account SID | unset → no approval dispatch |
| `RUNTIMEX_WHATSAPP_AUTH_TOKEN` | Twilio auth token | — |
| `RUNTIMEX_WHATSAPP_FROM` | Sender, e.g. `whatsapp:+14155238886` | — |
| `RUNTIMEX_WHATSAPP_PUBLIC_URL` | Exact public URL of `/v1/channels/whatsapp/inbound`, so Twilio webhook signatures are validated | unset → signatures not checked (a startup warning says so) |
| `RUNTIMEX_APPROVAL_CODE_KEY` | Hex, ≥ 32 bytes. Keys approval-code MACs; with `-db`, makes in-flight approvals durable | unset → codes in memory; a malformed value **refuses to start** |
| `RUNTIMEX_WHATSAPP_NUMBERS` | Development-only fallback number map. Production uses subject contacts (below) | unset |

Twilio webhook URL to configure in the Twilio console:
`https://<your-host>/v1/channels/whatsapp/inbound` — and set the same value in
`RUNTIMEX_WHATSAPP_PUBLIC_URL`.

## 3. Provisioning a tenant

All commands write the database `serve -db` reads, through the same validation
the engine applies.

```bash
# An agent key — printed once; store it immediately.
runtimex admin key create -db rtx.db -tenant ten_acme \
  -agent-name payments-agent -agent-version 1.0.0

# Subjects your application acts for. The role is the only role policies will
# trust; the contact is where approval codes go (E.164).
runtimex admin subject set -db rtx.db -tenant ten_acme \
  -id usr_083 -type user -role driver -contact +2348012345678

# The tool, from a reviewed manifest (format below). Its digest is pinned.
runtimex admin tool register -db rtx.db -tenant ten_acme -manifest wallet.json

# What the agent may attempt. Policy still decides every individual call.
runtimex admin grant -db rtx.db -tenant ten_acme \
  -agent-name payments-agent -tool wallet -ops balance,topup,withdraw

# The downstream secret — piped, never typed or passed as a flag.
printf '%s' "$WALLET_API_SECRET" | \
  runtimex admin secret enroll -db rtx.db -tenant ten_acme -tool wallet

# Where authorized actions are executed. {operation} becomes the operation name.
runtimex admin upstream set -db rtx.db -tenant ten_acme -tool wallet \
  -url 'https://api.your-rail.example/v1/{operation}'
```

### How `/v1/execute` calls your provider

On a permitting verdict RuntimeX sends `POST <url>` with:

- the credential in `Authorization: Bearer <secret>` by default, or in any other
  header via `-auth-header X-Api-Key` (raw value; add `-auth-prefix` if your
  provider wants one);
- the parameters as canonical JSON **after** obligations were applied
  (redacted fields removed, caps enforced);
- `Idempotency-Key` set to the action contract id — have your provider honour it
  so an authorized action can never execute twice.

Redirects are never followed (the 3xx is returned), so the credential only ever
goes to the host you configured. Endpoints must be HTTPS; `-allow-insecure-http`
permits plain HTTP to a loopback host for local development only. A DENY or an
unsatisfied REQUIRE_APPROVAL never reaches your provider at all.

The provider's response is screened before the agent sees it. If it contains a
secret (API key, token, private key, RuntimeX key) or a payment card number,
the body is withheld: the agent gets `executed: true`, the upstream status,
`response_withheld: true` and the classifications — enough to know the action
happened and must not be retried, but not the sensitive content. Other PII such
as an email address is passed through and flagged in
`response_classifications`.

Names must line up with your policy packs: a rule matching
`agent: ["payments-agent"]` only fires for keys created with that `-agent-name`,
and `tool:`/`operation` in rules must match the manifest.

### Tool manifest format

```json
{
  "id": "tl_wallet",
  "name": "wallet",
  "source": "https://api.your-rail.example",
  "description": "Wallet operations.",
  "operations": [
    { "name": "balance",  "description": "Read balance.", "sensitivity": "low",      "reversibility": "reversible" },
    { "name": "topup",    "description": "Add funds.",    "sensitivity": "medium",   "reversibility": "compensable",
      "compensating_operation": "reverse_topup" },
    { "name": "withdraw", "description": "Pay out.",      "sensitivity": "critical", "reversibility": "irreversible" }
  ]
}
```

`sensitivity`: `low` · `medium` · `high` · `critical`.
`reversibility`: `reversible` · `compensable` (must name a
`compensating_operation`) · `irreversible`. Unknown fields are rejected, so a
misspelled constraint fails loudly instead of being silently dropped.

### Managing and revoking

Every change below takes effect on a **running** server immediately — `serve
-db` reads this database on each request — and is recorded in the admin audit
log.

```bash
runtimex admin show -db rtx.db -tenant ten_acme        # keys, subjects, tools, grants, enforcement mode

# A key leaked? Revoke it by the digest prefix `key list` shows. The next
# request presenting it gets 401.
runtimex admin key list   -db rtx.db -tenant ten_acme
runtimex admin key revoke -db rtx.db -digest 360c42236694
runtimex admin key rotate -db rtx.db -digest 360c42236694   # new key, same identity; old one revoked

runtimex admin grant revoke   -db rtx.db -tenant ten_acme -agent-name payments-agent -tool wallet -ops withdraw
runtimex admin tool status    -db rtx.db -tenant ten_acme -tool wallet -status disabled   # incident stop
runtimex admin secret remove  -db rtx.db -tenant ten_acme -tool wallet
runtimex admin upstream remove -db rtx.db -tenant ten_acme -tool wallet
runtimex admin subject remove -db rtx.db -tenant ten_acme -id usr_083

runtimex admin audit -db rtx.db              # who changed what, when
runtimex admin audit -db rtx.db -verify      # detect edited, reordered or deleted entries
```

Listings never show key material, secrets or full phone numbers (contacts appear
as `••••5678`). The audit chain detects partial tampering; like an unanchored
evidence log, it cannot stop someone with write access to the database file from
rewriting it wholesale — restrict who can reach that file.

## 4. Evidence anchoring (recommended)

```bash
runtimex keygen -priv anchor.priv -pub anchor.pub          # once; keep anchor.priv off data-plane hosts
runtimex anchor -evidence runtimex-evidence.log -anchors anchors.log \
  -anchor-key anchor.priv -key-id prod-2026                # on a schedule
runtimex verify -evidence runtimex-evidence.log -anchors anchors.log -anchor-key anchor.pub
```

### Write-once copies in S3 (strongly recommended)

A local `anchors.log` can be deleted by whoever controls the host. Add S3 Object
Lock so every anchor also lands where nobody can alter or delete it:

```bash
export AWS_ACCESS_KEY_ID=...  AWS_SECRET_ACCESS_KEY=...   # AWS_SESSION_TOKEN for STS
runtimex anchor -evidence runtimex-evidence.log -anchors anchors.log \
  -anchor-key anchor.priv -key-id prod-2026 \
  -s3-bucket your-evidence-bucket -s3-region eu-west-1 \
  -s3-prefix runtimex/prod/ -s3-retain-days 2555           # e.g. 7 years
```

What you set up once, as the bucket owner:

- Create the bucket **with Object Lock enabled** (it cannot be added later).
- Give RuntimeX's credentials only `s3:PutObject` and `s3:PutObjectRetention` on
  `arn:aws:s3:::your-evidence-bucket/runtimex/prod/*` — no read, no delete.
- `-s3-mode COMPLIANCE` (default) means nobody, including the root account, can
  shorten retention. `GOVERNANCE` allows privileged bypass; prefer COMPLIANCE for
  evidence.

If the upload fails, the command fails and writes no local anchor, so you are
never left believing you have a locked copy when you do not. S3-compatible stores
(e.g. MinIO with object locking) work via `-s3-endpoint https://…`.

To audit: download the objects, concatenate them into one file, and run
`runtimex verify -evidence … -anchors <that file> -anchor-key anchor.pub`.

This path is verified against AWS's published SigV4 test vectors and a fake S3,
but not yet against a live bucket — do one test run into your bucket first.

## 5. The deployment mistake to avoid

After `admin secret enroll`, **remove that credential from every agent**. An
agent that still holds a downstream key can call the provider directly and
RuntimeX becomes advisory for that tool. RuntimeX cannot detect this for you.

## 6. Who approves: `subject:self` and `role:<name>`

A policy's `approval.approvers` names **who** may approve, never a phone
number — numbers come only from the directory.

```yaml
approval:
  approvers: ["role:finance"]      # or ["subject:self"], or both
  channel: whatsapp
  timeout: 300s
  on_timeout: deny
```

- `subject:self` — the subject the action is for confirms it on their own
  registered number.
- `role:finance` — every member of the tenant's `finance` role (up to 10, in id
  order) receives **their own** one-time code, valid only when replied from
  their own number. The first valid reply approves; later replies do nothing.
- **Separation of duties:** the requester is never on their own roster — neither
  by subject id nor by a phone number they share with a role member.
- Register approvers like any subject:
  `runtimex admin subject set -db rtx.db -tenant ten_acme -id fin_ada -type user -role finance -contact +2348012345678`
- Any other selector (e.g. `role finance`, `subject:me`) is rejected when the
  policy loads, rather than compiling into an approval nobody can grant.

## 7. Operator dashboard

```bash
runtimex admin key create -db rtx.db -tenant ten_acme -agent-name ops -agent-version 1 -class control_plane
runtimex dashboard -db rtx.db -evidence runtimex-evidence.log      # http://127.0.0.1:8081
```

Sign in with the **control-plane** key; it is kept only for that browser tab.
Agent (data-plane) keys are refused, and each key sees only its own tenant.
Everything shown is computed from the evidence log on each request — no sample
data, no separate store — and every row carries its evidence hash. If the chain
fails verification, the dashboard says so at the top.

The dashboard serves on loopback by default. To serve it on another address you
must give it TLS (`-tls-cert`, `-tls-key`); it refuses to send the key in the
clear. Keep it off the data-plane port agents reach.

It does not show the monetary value of blocked actions: RuntimeX never stores
action parameters, only their hash. Showing amounts would mean storing them —
a privacy decision, not a display option.

## 8. MCP proxy settings

| Variable | Used by | Purpose |
|---|---|---|
| `RUNTIMEX_KEY` | `mcp run`, `mcp http` | Data-plane API key the proxy decides with |
| `RUNTIMEX_SUBJECT` | `mcp run`, `mcp http` | Subject the agent acts for (or `-subject`) |
| `RUNTIMEX_MCP_AUTH` | `mcp pin -upstream` | Full `Authorization` value for a remote MCP server that needs one, e.g. `Bearer ...` — that server's own credential, never a RuntimeX key |

See [mcp.md](mcp.md) for the setup walk-through.
