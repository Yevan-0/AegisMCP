import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";

/**
 * Request side: the case argument must be a string equal to the token's
 * allowed_case_id. Runs on Zod-parsed arguments only.
 */
export function isRequestInScope(args: Readonly<Record<string, unknown>>, caseArgument: string, allowedCaseId: string): boolean {
  const value = Object.hasOwn(args, caseArgument) ? args[caseArgument] : undefined;
  return typeof value === "string" && value === allowedCaseId;
}

/** Anything that looks like a customer id, including malformed ones. */
const CUSTOMER_ID_TOKEN = /CUS-\d+/g;

/**
 * Response side: every customer id anywhere in the result (text content,
 * structuredContent, nested JSON) must equal allowed_case_id.
 *
 * The request check proves what the agent asked for; this check covers what the
 * upstream actually returned (a broad search, an upstream bug, a compromised
 * upstream). A violation blocks the whole response. Filtering would be riskier:
 * it is easy to strip the id field and still leak the rest of the record.
 *
 * Limit: it only sees data that carries a customer id. Upstream-side scoping
 * stays necessary; this is a backstop, not the only control.
 */
export function foreignCustomerIds(result: CallToolResult, allowedCaseId: string): string[] {
  const found = JSON.stringify(result).match(CUSTOMER_ID_TOKEN) ?? [];
  return [...new Set(found.filter((id) => id !== allowedCaseId))];
}
