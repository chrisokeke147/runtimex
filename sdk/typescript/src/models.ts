/**
 * Typed views of a RuntimeX decision.
 *
 * These mirror the gateway's wire contract one-to-one. They are read models:
 * the SDK never constructs a decision, it only parses one RuntimeX produced, so
 * every field here is whatever RuntimeX said and nothing the caller can assert.
 *
 * The verdict vocabulary and the `permitsExecution` predicate match the engine
 * exactly, so a TypeScript caller reasons about a decision the same way the
 * gateway and the Go/Python SDKs do.
 */

/** The four verdicts RuntimeX can return. */
export type Verdict =
  | "ALLOW"
  | "DENY"
  | "REQUIRE_APPROVAL"
  | "ALLOW_WITH_OBLIGATIONS";

export const ALLOW = "ALLOW";
export const DENY = "DENY";
export const REQUIRE_APPROVAL = "REQUIRE_APPROVAL";
export const ALLOW_WITH_OBLIGATIONS = "ALLOW_WITH_OBLIGATIONS";

const PERMITTING = new Set<string>([ALLOW, ALLOW_WITH_OBLIGATIONS]);

/** True only for the verdicts that permit execution. Computed from the verdict
 * locally, so it can never disagree with the vocabulary the SDK knows. */
export function permits(verdict: string): boolean {
  return PERMITTING.has(verdict);
}

/** One machine-readable reason contributing to a decision. */
export interface Reason {
  code: string;
  detail: string;
  policy: string;
  riskWeight: number;
}

/** The deterministic risk signal. Advisory input to policy, never the decision
 * itself. */
export interface Risk {
  score: number;
  band: string;
}

/**
 * A condition RuntimeX attached to a permitting decision.
 *
 * `kind` is `"redact"` or `"constrain_parameter"`. For a plain `decide` these
 * are advisory to the caller; on the enforced `execute` path RuntimeX applies
 * them itself before the downstream call.
 */
export interface Obligation {
  kind: string;
  paths: readonly string[];
  path: string;
  max: number;
  reason: string;
}

/** The out-of-band approval a REQUIRE_APPROVAL verdict demands. */
export interface Approval {
  approvers: readonly string[];
  channel: string;
  timeoutMs: number;
  onTimeout: string;
  requireReauth: boolean;
}

/** The record's position in the tamper-evident chain — what `runtimex verify`
 * recomputes. */
export interface Evidence {
  sequence: number;
  prevHash: string;
  hash: string;
}

/**
 * Provenance for a piece of the agent's input.
 *
 * Mark anything the agent did not itself author as `untrusted: true` — an email
 * body, a fetched web page, a RAG chunk, a tool result, an inbound message.
 * That flag is what arms RuntimeX's untrusted-content rules (the EchoLeak
 * class): a consequential action triggered by untrusted content is gated even
 * when the model was fully convinced it should proceed.
 *
 * `untrusted` defaults to true when omitted (see {@link source}).
 */
export interface Source {
  uri?: string;
  kind?: string;
  untrusted?: boolean;
}

/** Build a Source with `untrusted` defaulting to true. */
export function source(s: Source): Required<Pick<Source, "untrusted">> & Source {
  return { uri: s.uri ?? "", kind: s.kind ?? "", untrusted: s.untrusted ?? true };
}

/** A RuntimeX decision, as returned by `RuntimeX.decide`. */
export interface Decision {
  decisionId: string;
  verdict: Verdict | string;
  allowed: boolean;
  reasons: readonly Reason[];
  risk: Risk;
  obligations: readonly Obligation[];
  approval: Approval | null;

  tool: string;
  operation: string;
  parametersHash: string;

  policyBundle: string;
  engineVersion: string;
  evidence: Evidence;

  decidedAt: string;
  evaluatedMicros: number;

  /** True only for ALLOW and ALLOW_WITH_OBLIGATIONS. */
  readonly permitsExecution: boolean;
  readonly requiresApproval: boolean;
  readonly denied: boolean;
  readonly reasonCodes: readonly string[];
}

/** The result of an enforced `RuntimeX.execute` call. */
export interface Execution {
  decisionId: string;
  verdict: Verdict | string;
  /** Whether the downstream call happened. */
  executed: boolean;
  /** Whether RuntimeX supplied the credential (vs. the tool being advisory). */
  brokered: boolean;
  upstreamStatus: number;
  upstreamBody: string;

  /**
   * True when the provider's response contained a secret or card number and
   * RuntimeX held the body back from the agent. The action still executed —
   * do not retry it.
   */
  responseWithheld: boolean;
  /** What was found in the response (e.g. "secret.api_key"), never the content. */
  responseClassifications: readonly string[];

  tool: string;
  operation: string;
  parametersHash: string;

  evidence: Evidence;

  readonly permitsExecution: boolean;
}

// ---- parsing (wire snake_case -> camelCase) ---------------------------------

/* eslint-disable @typescript-eslint/no-explicit-any */
type Wire = Record<string, any>;

const str = (v: unknown): string => (typeof v === "string" ? v : "");
const num = (v: unknown): number => (typeof v === "number" ? v : Number(v) || 0);
const bool = (v: unknown): boolean => v === true;

function parseReason(d: Wire): Reason {
  return { code: str(d.code), detail: str(d.detail), policy: str(d.policy), riskWeight: num(d.risk_weight) };
}

function parseObligation(d: Wire): Obligation {
  return {
    kind: str(d.kind),
    paths: Array.isArray(d.paths) ? d.paths.map(str) : [],
    path: str(d.path),
    max: num(d.max),
    reason: str(d.reason),
  };
}

function parseApproval(d: Wire): Approval {
  return {
    approvers: Array.isArray(d.approvers) ? d.approvers.map(str) : [],
    channel: str(d.channel),
    timeoutMs: num(d.timeout_ms),
    onTimeout: str(d.on_timeout),
    requireReauth: bool(d.require_reauth),
  };
}

export function parseDecision(d: Wire): Decision {
  const verdict = str(d.verdict);
  const reasons = Array.isArray(d.reasons) ? d.reasons.map(parseReason) : [];
  return {
    decisionId: str(d.decision_id),
    verdict,
    allowed: bool(d.allowed),
    reasons,
    risk: { score: num(d.risk?.score), band: str(d.risk?.band) },
    obligations: Array.isArray(d.obligations) ? d.obligations.map(parseObligation) : [],
    approval: d.approval ? parseApproval(d.approval) : null,
    tool: str(d.tool),
    operation: str(d.operation),
    parametersHash: str(d.parameters_hash),
    policyBundle: str(d.policy_bundle),
    engineVersion: str(d.engine_version),
    evidence: { sequence: num(d.evidence_sequence), prevHash: str(d.evidence_prev_hash), hash: str(d.evidence_hash) },
    decidedAt: str(d.decided_at),
    evaluatedMicros: num(d.evaluated_micros),
    // Predicates computed locally from the verdict, never from the wire flags.
    permitsExecution: permits(verdict),
    requiresApproval: verdict === REQUIRE_APPROVAL,
    denied: verdict === DENY,
    reasonCodes: reasons.map((r) => r.code),
  };
}

export function parseExecution(d: Wire): Execution {
  const verdict = str(d.verdict);
  return {
    decisionId: str(d.decision_id),
    verdict,
    executed: bool(d.executed),
    brokered: bool(d.brokered),
    upstreamStatus: num(d.upstream_status),
    upstreamBody: str(d.upstream_body),
    responseWithheld: bool(d.response_withheld),
    responseClassifications: Array.isArray(d.response_classifications)
      ? d.response_classifications.map(str)
      : [],
    tool: str(d.tool),
    operation: str(d.operation),
    parametersHash: str(d.parameters_hash),
    evidence: { sequence: num(d.evidence_sequence), prevHash: "", hash: str(d.evidence_hash) },
    permitsExecution: permits(verdict),
  };
}

/** Untrusted content the agent read, submitted to `inspect` before it acts. */
export interface Content {
  uri: string;
  text: string;
  kind?: string;
}

export interface InspectFinding {
  uri: string;
  classes: readonly string[];
}

/**
 * Outcome of `RuntimeX.inspect`. `tainted` means injection indicators were
 * found: later actions in the session are treated as triggered by untrusted
 * content. `semantic` is "queued", "disabled" or "dropped".
 */
export interface InspectResult {
  tainted: boolean;
  findings: readonly InspectFinding[];
  semantic: string;
}

export function parseInspect(d: Wire): InspectResult {
  return {
    tainted: bool(d.tainted),
    semantic: str(d.semantic) || "disabled",
    findings: Array.isArray(d.findings)
      ? d.findings.map((f: Wire) => ({
          uri: str(f.uri),
          classes: Array.isArray(f.classes) ? f.classes.map(str) : [],
        }))
      : [],
  };
}
