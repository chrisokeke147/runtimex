/**
 * A runnable RuntimeX quickstart, mirroring the TRY wallet scenario.
 *
 * Run the server it targets with the TRY pack seeded:
 *
 *     runtimex serve -seed try-wallet
 *
 * Then, from sdk/typescript:
 *
 *     RUNTIMEX_URL=http://localhost:8080 \
 *     RUNTIMEX_KEY=rtx_test_agent_0000000000000000 \
 *     node examples/quickstart.ts
 *
 * A published app imports `@runtimex/sdk`; this example imports from source so
 * it runs against the working tree. Nothing here is mocked — every decision
 * comes from the engine.
 */

import { RuntimeX, TransportError, Unavailable } from "../src/index.ts";

async function main(): Promise<number> {
  const base = process.env.RUNTIMEX_URL ?? "http://localhost:8080";
  const key = process.env.RUNTIMEX_KEY;
  if (!key) {
    console.error("set RUNTIMEX_KEY to a data-plane API key");
    return 2;
  }

  const rx = new RuntimeX(base, { apiKey: key });
  if (!(await rx.healthy())) {
    console.error(`RuntimeX at ${base} is not reachable`);
    return 1;
  }

  // Subject IDs seeded by the try-wallet pack: a rider and a driver.
  for (const [label, subject] of [["rider", "usr_211"], ["driver", "usr_083"]] as const) {
    try {
      const d = await rx.decide({
        tool: "wallet",
        operation: "withdraw",
        subjectId: subject,
        parameters: { amount_minor: 240000, account_number: "0123456789", currency: "NGN" },
        sources: [{ uri: "wa://text/inbound", kind: "whatsapp.text" }],
      });
      let line = `${label}: ${d.verdict}  reasons=[${d.reasonCodes.join(", ")}]  ` +
        `risk=${d.risk.score}/${d.risk.band}  evidence#${d.evidence.sequence}`;
      if (d.requiresApproval && d.approval) {
        line += `\n    approval via ${d.approval.channel}, timeout ${d.approval.timeoutMs}ms, ` +
          `on_timeout=${d.approval.onTimeout}`;
      }
      console.log(line);
    } catch (e) {
      if (e instanceof TransportError || e instanceof Unavailable) {
        // Fail closed: RuntimeX could not vouch for this action.
        console.log(`${label}: could not decide (${e.message}) -> treat as DENY`);
        continue;
      }
      throw e;
    }
  }
  return 0;
}

main().then((c) => {
  process.exitCode = c;
});
