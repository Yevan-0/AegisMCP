import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";

export type DenyCode =
  | "TOOL_NOT_TRUSTED"
  | "INVALID_ARGUMENTS"
  | "CASE_SCOPE_VIOLATION"
  | "APPROVAL_REQUIRED"
  | "RESPONSE_SCOPE_VIOLATION"
  | "UPSTREAM_ERROR";

/**
 * What the agent may learn from a denial. Request-side codes help an honest
 * agent correct itself and reveal nothing about other customers, because they
 * are decided before the upstream is contacted. Response-side failures collapse
 * to POLICY_DENIED: saying "the result held another customer" would confirm that
 * such data exists.
 */
const AGENT_VISIBLE: Readonly<Record<DenyCode, string>> = {
  TOOL_NOT_TRUSTED: "TOOL_NOT_TRUSTED",
  INVALID_ARGUMENTS: "INVALID_ARGUMENTS",
  CASE_SCOPE_VIOLATION: "CASE_SCOPE_VIOLATION",
  APPROVAL_REQUIRED: "APPROVAL_REQUIRED",
  RESPONSE_SCOPE_VIOLATION: "POLICY_DENIED",
  UPSTREAM_ERROR: "POLICY_DENIED",
};

/** A generic denial: no argument values, no validation details, no upstream text. */
export function denialResult(code: DenyCode, requestId: string): CallToolResult {
  return {
    isError: true,
    content: [{ type: "text", text: `Denied by AegisMCP policy (${AGENT_VISIBLE[code]}). Reference: ${requestId}` }],
  };
}
