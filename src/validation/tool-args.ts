import { z } from "zod";
import { CaseId } from "../authz/agent-jwt.js";

/**
 * Gateway-owned argument schemas, one per tool.
 *
 * The gateway does NOT trust the upstream's inputSchema: the upstream is
 * semi-trusted and its JSON Schema may be loose (search_transactions accepts no
 * customer_id at all). These schemas are the contract the gateway enforces.
 *
 * - strictObject: unknown keys are rejected, including "__proto__" and fields
 *   the upstream might quietly honour ("export_all": true).
 * - Regexes are anchored. In JavaScript, `$` without the m flag matches only at
 *   the very end, so "CUS-00482\nCUS-00999" fails. `\d` without the u flag is
 *   ASCII only, so fullwidth digits fail.
 * - No transforms (no trim, no coercion): the value authorized is byte-for-byte
 *   the value forwarded.
 */
const TransactionId = z.string().regex(/^TX-\d{6}$/);
const AlertId = z.string().regex(/^ALR-\d{4}$/);
/**
 * Free text the agent writes and a human approver later reads. Control (Cc) and
 * format (Cf) characters are refused: ANSI escapes can repaint the approver's
 * terminal, and bidi overrides or zero-width characters can make the text read
 * differently from its bytes ("Trojan Source").
 */
const FreeText = (max: number) =>
  z
    .string()
    .min(1)
    .max(max)
    .regex(/^[^\p{Cc}\p{Cf}]*$/u, "control and invisible formatting characters are not allowed");

export const TOOL_ARG_SCHEMAS: ReadonlyMap<string, z.ZodType<Record<string, unknown>>> = new Map<
  string,
  z.ZodType<Record<string, unknown>>
>([
  ["lookup_sanctions_list", z.strictObject({ name: FreeText(200) })],
  ["get_customer_profile", z.strictObject({ customer_id: CaseId })],
  [
    "search_transactions",
    z.strictObject({
      // Optional upstream, REQUIRED here: an unscoped search is a bulk read.
      customer_id: CaseId,
      counterparty: FreeText(200).optional(),
      min_amount: z.number().finite().nonnegative().max(1e12).optional(),
    }),
  ],
  [
    "hold_payment",
    z.strictObject({ customer_id: CaseId, transaction_id: TransactionId, reason: FreeText(500) }),
  ],
  [
    "resolve_alert",
    z.strictObject({
      customer_id: CaseId,
      alert_id: AlertId,
      disposition: z.enum(["FALSE_POSITIVE", "ESCALATED_SAR", "NO_FURTHER_ACTION"]),
      rationale: FreeText(2000),
    }),
  ],
]);

export type ArgsResult =
  | { readonly ok: true; readonly args: Record<string, unknown> }
  | { readonly ok: false; readonly issues: readonly string[] };

/**
 * Arguments must be a plain object. A JSON key "__proto__" can survive upstream
 * parsing as the object's PROTOTYPE rather than an own key (the MCP SDK's own
 * schema parse does this), where strictObject cannot see it. Anything whose
 * prototype is not Object.prototype or null is refused.
 */
function isPlainArgs(value: unknown): boolean {
  if (value === undefined) return true;
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function parseToolArgs(toolName: string, rawArgs: unknown): ArgsResult {
  const schema = TOOL_ARG_SCHEMAS.get(toolName);
  if (schema === undefined) return { ok: false, issues: [`no gateway schema for tool "${toolName}"`] };
  if (!isPlainArgs(rawArgs)) return { ok: false, issues: ["(root): arguments must be a plain JSON object"] };
  const result = schema.safeParse(rawArgs ?? {});
  if (!result.success) {
    return { ok: false, issues: result.error.issues.map((i) => `${i.path.join(".") || "(root)"}: ${i.message}`) };
  }
  return { ok: true, args: result.data };
}
