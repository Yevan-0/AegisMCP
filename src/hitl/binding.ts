import type { ApprovalClaims } from "./approval-token.js";
import type { PendingApproval } from "./queue.js";

export type BindingFailure =
  | "UNKNOWN_REQUEST"
  | "TOOL_MISMATCH"
  | "ARGS_MISMATCH"
  | "REQUESTER_MISMATCH"
  | "SELF_APPROVAL";

export interface BindingInput {
  readonly claims: ApprovalClaims;
  /** The gateway's own record for claims.requestId, or undefined if none is pending. */
  readonly record: PendingApproval | undefined;
  /** What the agent is trying to execute right now. */
  readonly current: { readonly toolName: string; readonly argsHash: string; readonly analystId: string; readonly caseId: string };
  readonly requireDistinctApprover: boolean;
}

/**
 * Pure check that a verified approval covers exactly this call. Three copies of
 * each value must agree: the approval's claims, the gateway's pending record and
 * the call being executed. Any difference means the arguments, tool or caller
 * changed after a human looked.
 */
export function checkApprovalBinding(input: BindingInput): { ok: true } | { ok: false; reason: BindingFailure } {
  const { claims, record, current } = input;
  if (record === undefined) return { ok: false, reason: "UNKNOWN_REQUEST" };
  if (claims.toolName !== record.toolName || current.toolName !== record.toolName) return { ok: false, reason: "TOOL_MISMATCH" };
  if (claims.argsHash !== record.argsHash || current.argsHash !== record.argsHash) return { ok: false, reason: "ARGS_MISMATCH" };
  if (
    claims.requestingAnalystId !== record.analystId ||
    current.analystId !== record.analystId ||
    claims.caseId !== record.caseId ||
    current.caseId !== record.caseId
  ) {
    return { ok: false, reason: "REQUESTER_MISMATCH" };
  }
  if (input.requireDistinctApprover && claims.approverId === record.analystId) return { ok: false, reason: "SELF_APPROVAL" };
  return { ok: true };
}
