# MCP: putting RuntimeX in front of an MCP server

`runtimex mcp` is a Model Context Protocol proxy. Your MCP client (Claude
Desktop, an agent framework) launches RuntimeX instead of the server; RuntimeX
launches the real server behind it and mediates every message.

```
MCP client  ⇄  runtimex mcp run  ⇄  your MCP server
                    │
                    └─ /v1/decide on every tools/call
```

MCP is an adapter here, not part of the engine: the proxy calls the same
`/v1/decide` any client uses, and applies obligations and response screening
through the same shared code as `/v1/execute`.

## What it enforces

| Control | Behaviour |
|---|---|
| **Manifest pinning** | Each tool's name, description and input schema is hashed and compared with your reviewed pin file. A tool that is unpinned, or whose definition changed after review — the *tool poisoning* attack — is **hidden from the model and refused** if called anyway. |
| **Authorization** | Every `tools/call` is decided by RuntimeX before the server sees it. DENY and REQUIRE_APPROVAL return a tool error to the model; the server is never called. |
| **Fail closed** | If RuntimeX cannot be reached, the call is refused. |
| **Deny by default** | Nothing is callable until the tool list has been verified; a `tools/list_changed` notification revokes approval until tools are re-listed and re-verified. |
| **Obligations** | Redactions and caps are applied to the call's arguments before forwarding. |
| **Result screening** | A tool result containing a secret or card number is withheld from the model. |
| **Untrusted context** | Calls are tagged as coming from an agent whose context may hold untrusted content, arming RuntimeX's untrusted-content rules. `-trusted-context` turns this off (not recommended). |

## Setting it up

**1. Pin the server's tools** — and read what you are approving:

```bash
runtimex mcp pin -pins wallet-pins.json -server wallet \
  -manifest-out wallet-tool.json -- npx your-wallet-mcp-server
```

```
TOOL          DIGEST             DESCRIPTION
balance       be1bfb6a68fe0448   Read the wallet balance.
withdraw      a141ce3d5bda3dc8   Withdraw funds to a bank account.
```

The descriptions are exactly what the model will read. Pin a subset with
`-only balance,withdraw`.

**2. Register the server as a RuntimeX tool.** `-manifest-out` drafts a manifest
with one operation per MCP tool, **every one defaulting to high / irreversible**.
Lower only what you have reviewed (e.g. `balance` → low / reversible), then:

```bash
runtimex admin tool register -db rtx.db -tenant ten_acme -manifest wallet-tool.json
runtimex admin grant -db rtx.db -tenant ten_acme -agent-name my-agent -tool wallet -ops balance,withdraw
```

Policies then address MCP tools as operations of that tool
(`tool: ["wallet"]`, operation `withdraw`).

**3. Point your MCP client at the proxy** instead of the server:

```json
{
  "mcpServers": {
    "wallet": {
      "command": "runtimex",
      "args": ["mcp", "run", "-pins", "/etc/runtimex/wallet-pins.json",
               "-tool", "wallet", "-url", "https://runtimex.internal:8080",
               "--", "npx", "your-wallet-mcp-server"],
      "env": { "RUNTIMEX_KEY": "rtx_dp_…", "RUNTIMEX_SUBJECT": "usr_083" }
    }
  }
}
```

The key comes only from `RUNTIMEX_KEY`. Stdout carries the protocol and nothing
else; RuntimeX's diagnostics (refusals, hidden tools, withheld results) go to
stderr.

## Remote MCP servers (Streamable HTTP)

For a server reached over HTTP instead of launched locally:

```bash
RUNTIMEX_KEY=rtx_dp_… runtimex mcp http -listen 127.0.0.1:9001 \
  -upstream https://mcp.example.com/mcp -pins wallet-pins.json -tool wallet \
  -url https://runtimex.internal:8080
```

Point your MCP client at `http://127.0.0.1:9001/mcp` instead of the server. The
same controls apply, plus:

- **Streams are mediated too.** Responses may be JSON or Server-Sent Events;
  tool lists are filtered and results screened event by event, with event ids,
  names and keep-alives preserved (resumption keeps working).
- **Per-session state.** Verified tools and in-flight requests are tracked per
  `Mcp-Session-Id`: one session's verified tool list never approves calls in
  another. Decisions use RuntimeX session `mcp-http:<session id>`.
- **DNS-rebinding defence.** A request whose `Origin` is not loopback is refused
  (`403`), as the MCP transport spec requires of local servers.
- **Loopback only.** Whoever can reach the proxy acts with your RuntimeX key,
  so it refuses any non-loopback listen address.
- **Batches** containing `tools/*` requests are refused (MCP removed batching);
  other batches pass through.
- The client's own `Authorization` header is passed to the MCP server
  unchanged — authenticating to the server remains the client's business.
- `pin` currently launches stdio servers only; pin an HTTP server's tools by
  running its stdio build, or write the pin file from its reviewed `tools/list`.

## Poisoned tool results taint the session

A tool result is content the agent reads. If a result carries prompt-injection
indicators, the proxy reports it to RuntimeX **before** the client receives it,
so the session is tainted before the model chooses its next tool call. Later
high-sensitivity calls in that session then need approval (see
[injection.md](injection.md)). The result itself is still delivered — RuntimeX
gates what the model can *do*, not what it can *read* — unless it contains a
secret or card number, which is withheld.

## When the server changes

If the server updates a tool's description or schema, the proxy hides it and
logs `hid tool "x": definition changed since it was pinned`. Review the change,
re-run `runtimex mcp pin`, and re-register the manifest if operations changed.

## Limits

- The proxy mediates `tools/*`. Resources and prompts pass through unmediated.
- Stdio and Streamable HTTP servers are covered; the older HTTP+SSE transport (two endpoints) is not.
- Pinning proves a definition is the one you reviewed; it cannot tell you the
  reviewed definition is benign. Read it.
