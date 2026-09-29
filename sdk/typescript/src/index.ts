/**
 * RuntimeX — the authorization and accountability layer for consequential AI
 * actions.
 *
 * This is the TypeScript SDK. It wraps the RuntimeX data-plane API so an agent
 * asks "is this action permitted?" with one call and gets back a verdict plus
 * the evidence record that proves it.
 *
 * ```ts
 * import { RuntimeX } from "@runtimex/sdk";
 *
 * const rx = new RuntimeX("http://localhost:8080", { apiKey: "rtx_..." });
 * const d = await rx.decide({
 *   tool: "wallet", operation: "withdraw", subjectId: "usr_083",
 *   parameters: { amount_minor: 240000, account_number: "0123456789" },
 * });
 * if (d.permitsExecution) doTheWithdrawal();
 * else if (d.requiresApproval) waitForApproval(d.approval);
 * else refuse(d.reasonCodes);
 * ```
 *
 * The decision is made outside the model, so it holds even when the agent is
 * fully compromised.
 */

export { RuntimeX } from "./client.ts";
export type { DecideArgs, ClientOptions } from "./client.ts";
export {
  RuntimeXError,
  ConfigError,
  TransportError,
  APIError,
  Unauthenticated,
  Unavailable,
  Denied,
} from "./errors.ts";
export {
  ALLOW,
  DENY,
  REQUIRE_APPROVAL,
  ALLOW_WITH_OBLIGATIONS,
  permits,
  source,
} from "./models.ts";
export type {
  Verdict,
  Decision,
  Execution,
  Reason,
  Risk,
  Obligation,
  Approval,
  Evidence,
  Source,
  Content,
  InspectResult,
  InspectFinding,
} from "./models.ts";
