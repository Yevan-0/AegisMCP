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

/** Characters a reader does not see but a regex does: controls (except tab, newline, CR), format and default-ignorable. */
const INVISIBLE = /(?![\t\n\r])[\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}]/gu;

/** A \uXXXX escape behind any number of backslashes, so JSON nested inside JSON strings counts too. */
const UNICODE_ESCAPE = /\\+u([0-9a-f]{4})/gi;
const MAX_DECODE_PASSES = 4;

/**
 * The text as a reader could end up seeing it. DLP later strips invisible
 * characters and re-serializes JSON, which resolves escapes: an id hidden
 * either way would appear only after the scope check.
 */
function decoded(text: string): string {
  let out = text;
  for (let pass = 0; pass < MAX_DECODE_PASSES; pass += 1) {
    const next = out.replace(UNICODE_ESCAPE, (_match, hex: string) => String.fromCharCode(Number.parseInt(hex, 16)));
    if (next === out) break;
    out = next;
  }
  return out.normalize("NFKC").replace(INVISIBLE, "");
}

/**
 * Response side: every customer id anywhere in the result (text content,
 * structuredContent, nested JSON) must equal allowed_case_id.
 *
 * The request check proves what the agent asked for; this check covers what the
 * upstream actually returned (a broad search, an upstream bug, a compromised
 * upstream). A violation blocks the whole response. Filtering would be riskier:
 * it is easy to strip the id field and still leak the rest of the record.
 *
 * Ids are looked for both as sent and decoded (escapes, invisible characters,
 * compatibility forms such as fullwidth digits).
 *
 * Limit: it only sees data that carries a customer id, and an upstream that
 * encodes one some other way (base64, spelled out) is not caught. Upstream-side scoping
 * stays necessary; this is a backstop, not the only control.
 */
export function foreignCustomerIds(result: CallToolResult, allowedCaseId: string): string[] {
  const sent = JSON.stringify(result);
  const found = [sent, decoded(sent)].flatMap((text) => text.match(CUSTOMER_ID_TOKEN) ?? []);
  return [...new Set(found.filter((id) => id !== allowedCaseId))];
}
