import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import type { AgentClaims } from "../authz/agent-jwt.js";
import { foreignCustomerIds, isRequestInScope } from "../authz/case-scope.js";
import type { TrustedTool } from "../pinning/verify.js";
import { parseToolArgs } from "../validation/tool-args.js";
import type { DenyCode } from "./errors.js";

/**
 * Pure decision functions for the request pipeline. No I/O: the HTTP layer
 * authenticates, calls these, and acts on the Decision. Every stage returns
 * deny on doubt.
 *
 * Order: trusted-tool lookup (registry + pin) -> Zod parse -> case scope -> tag gate.
 * The tag gate does not decide WRITE_CRITICAL calls: it marks them for the async
 * HITL stage (src/hitl/gate.ts), which runs only after scope has passed, so an
 * out-of-scope write never even reaches a human.
 * ABAC runs on the PARSED arguments, and those same parsed arguments are what
 * gets forwarded: the authorized value and the executed value cannot differ.
 */

export type Decision<T> =
  | { readonly kind: "allow"; readonly value: T }
  | { readonly kind: "deny"; readonly code: DenyCode; readonly detail: string };

export interface CallRequest {
  readonly claims: AgentClaims;
  readonly toolName: string;
  readonly rawArgs: unknown;
}

export interface AuthorizedCall {
  readonly tool: TrustedTool;
  readonly args: Record<string, unknown>;
  /** True for WRITE_CRITICAL: the call must pass the HITL gate before it is forwarded. */
  readonly requiresApproval: boolean;
}

const deny = (code: DenyCode, detail: string) => ({ kind: "deny", code, detail }) as const;

export function authorizeCall(
  request: CallRequest,
  lookupTrusted: (name: string) => TrustedTool | undefined,
): Decision<AuthorizedCall> {
  const tool = lookupTrusted(request.toolName);
  if (tool === undefined) return deny("TOOL_NOT_TRUSTED", `tool "${request.toolName}" is not in the trusted set`);

  const parsed = parseToolArgs(request.toolName, request.rawArgs);
  if (!parsed.ok) return deny("INVALID_ARGUMENTS", parsed.issues.join("; "));

  const caseArgument = tool.policy.case_argument;
  if (caseArgument !== undefined && !isRequestInScope(parsed.args, caseArgument, request.claims.allowedCaseId)) {
    return deny("CASE_SCOPE_VIOLATION", `${caseArgument} is outside the token's case`);
  }

  return { kind: "allow", value: { tool, args: parsed.args, requiresApproval: tool.policy.tag === "WRITE_CRITICAL" } };
}

export function authorizeResponse(result: CallToolResult, claims: AgentClaims): Decision<CallToolResult> {
  const foreign = foreignCustomerIds(result, claims.allowedCaseId);
  if (foreign.length > 0) return deny("RESPONSE_SCOPE_VIOLATION", `result referenced ${foreign.length} other customer id(s)`);
  return { kind: "allow", value: result };
}
