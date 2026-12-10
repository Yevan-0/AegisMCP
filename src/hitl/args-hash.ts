import { hashCanonical } from "../crypto/hash.js";

/**
 * The value a human approves: SHA-256 over RFC 8785 canonical {tool, args}.
 * Binding the tool name in as well means an approval for hold_payment can never
 * cover resolve_alert with coincidentally identical arguments.
 */
export function computeArgsHash(toolName: string, args: Readonly<Record<string, unknown>>): string {
  return hashCanonical({ tool: toolName, args });
}
