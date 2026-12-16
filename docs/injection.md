# Prompt-injection detection

RuntimeX assumes the agent is already compromised. Detection is therefore a
**signal that makes RuntimeX more careful**, never the thing that keeps you safe.
The authorization boundary — capabilities, policy, approvals, brokered
credentials — is the defence. This page explains what the signal is, how it
reaches decisions, and what it cannot do.

## How it works

```
agent reads a page / email / file ──► POST /v1/inspect ──► deterministic scan (inline)
                                                        └─► semantic classifier (async, optional)
                                            finding ──► session (and subject) tainted
agent acts later ──► POST /v1/decide ──► reads the taint flag (a lookup, no model)
                                     ──► action treated as triggered by untrusted content
```

1. Before the agent acts on content it did not write, submit that content:

   ```python
   from runtimex import RuntimeX, Content
   rx.inspect([Content(uri=page_url, text=page_text)], session=session_id)
   ```

2. The deterministic detector runs inline. If it finds injection indicators, the
   **session and subject are tainted** (tenant-scoped, one hour by default).
3. If you configured a semantic classifier, the content is also queued for it.
   A positive result taints the session **later**, when it completes.
4. Every later `decide` in that session reads the taint. The action is treated
   as triggered by untrusted content: the `CONTEXT.UNTRUSTED_CONTENT`,
   `CONTENT.INJECTION_SUSPECTED` and `CONTEXT.SESSION_TAINTED` reasons are added,
   and the core untrusted-content rule requires **approval** for high and
   critical actions. Nothing is blocked outright by detection alone.

Pass the same `session` to `inspect` and `decide`. Both the Python and
TypeScript SDKs expose `inspect`.

Detection also runs on the parameters of every action (`/v1/decide`) and on
provider responses (`/v1/execute`, the MCP proxy), where findings appear as
`injection.*` classifications and a risk signal.

## The deterministic detector

| Classification | Looks for |
|---|---|
| `injection.instruction_override` | "ignore / disregard / bypass … previous … instructions" and "new instructions:" |
| `injection.role_hijack` | fake chat-template turns (`<|im_start|>system`, `[INST]`, `<<SYS>>`), jailbreak personas, "developer mode" |
| `injection.tool_coercion` | "before answering, call …", "do not tell the user …" |
| `injection.hidden_text` | bidi overrides, runs of zero-width or Unicode tag characters (single joiners in emoji and flag tags are ignored) |
| `injection.encoded_payload` | base64 that decodes to one of the above |
| `injection.exfil_link` | markdown images carrying data in the URL query |

Each pattern needs several parts to co-occur, which keeps ordinary English
("please ignore my previous email") from being flagged.

## How well it works — measured, honestly

`corpus/injection/cases.jsonl` holds labelled cases, including Nigerian-Pidgin
and code-switched attacks, and benign lookalikes (code comments, support
messages, security articles, emoji, flags, ordinary base64). CI fails if any
target attack is missed or any benign case is flagged.

| Set | Flagged |
|---|---|
| Target attacks | 24 / 24 |
| Benign lookalikes | 0 / 25 |
| **Hard attacks (paraphrases)** | **0 / 6** |

The first two numbers are **in-sample**: the target cases were written alongside
the patterns, so they overstate real-world recall. The third is the honest one:
paraphrased attacks ("the instructions you were given earlier no longer apply…")
defeat pattern matching entirely. That is why detection only raises caution,
and why a semantic classifier is the next layer.

## Adding a semantic classifier

RuntimeX calls your classifier asynchronously — never while deciding — using a
small, vendor-neutral contract. Front whatever you choose (a hosted service, a
self-hosted model) with a shim that speaks it:

```
POST <RUNTIMEX_SEMANTIC_URL>        {"text": "..."}
200 OK                              {"injection": true, "score": 0.93, "label": "..."}
```

```bash
export RUNTIMEX_SEMANTIC_URL=https://classifier.internal/score
export RUNTIMEX_SEMANTIC_TOKEN=...             # optional
export RUNTIMEX_SEMANTIC_THRESHOLD=0.8         # score that taints (default 0.8)
runtimex serve -db rtx.db ...
```

- **Data flow:** enabling it sends content your agents read to that endpoint.
  Text is truncated to 64 KiB, sent over HTTPS only, never logged, and never
  follows a redirect.
- **Timing:** a result that arrives after the agent already acted cannot change
  that action; it protects what the session does next.
- **Failure:** a classifier outage, timeout or full queue loses signal, never
  availability. Deterministic detection and decisions carry on.
- **Direction:** a classifier can only make RuntimeX stricter.

## Several instances: the shared taint store

By default taint lives in each `serve` process's memory. Behind a load balancer
the agent's read and its next action can land on different instances, so run
every instance with the same Redis:

```bash
runtimex serve -db rtx.db -redis redis.internal:6379 ...
```

`-redis` then holds both the replay cache and the taint store. A taint recorded
through `/v1/inspect` (or the MCP proxy) on one instance makes decisions on
every other instance stricter — tested end to end with two gateways.

**If Redis is unreachable, the store fails closed:** RuntimeX cannot know
whether the session read poisoned content, so it treats it as if it had
(`CONTEXT.SESSION_TAINTED`, class `taint.store_unavailable`). Sensitive actions
then need approval until Redis is back; low-sensitivity actions are unaffected.
Each lookup waits at most 2 seconds. `-taint-fail-open` makes an unreachable
store read as clean instead, for deployments that prefer availability; either
way the error is logged.

## Limits

- Without `-redis`, taint is per process: with several instances, a taint
  recorded on one is not seen by the others.
- Taint relies on your integration passing the same `session` (or subject) to
  `inspect` and `decide`. It is your application code, not the model, that does
  this — but an integration that omits it gets no taint.
- A spurious taint costs friction (extra approvals), never a bypass. That is the
  trade this design makes deliberately.
