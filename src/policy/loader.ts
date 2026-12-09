import { readFile } from "node:fs/promises";
import { parse } from "yaml";
import { z } from "zod";
import { PolicyFile } from "./schema.js";

export class PolicyLoadError extends Error {
  override readonly name = "PolicyLoadError";
}

/**
 * Parses policy YAML text. Fails closed: any problem throws, and callers must not
 * fall back to a default policy.
 *
 * - `maxAliasCount: 0` rejects YAML aliases, which removes "billion laughs"
 *   expansion and makes every value appear literally in the file a reviewer reads.
 * - `uniqueKeys: true` rejects duplicate keys, so a second `hold_payment:` entry
 *   cannot silently override the first.
 */
export function parsePolicy(text: string): PolicyFile {
  let raw: unknown;
  try {
    raw = parse(text, { maxAliasCount: 0, uniqueKeys: true, prettyErrors: true });
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : String(error);
    throw new PolicyLoadError(`Policy YAML is invalid: ${message}`);
  }

  const result = PolicyFile.safeParse(raw);
  if (!result.success) {
    throw new PolicyLoadError(`Policy does not match schema:\n${z.prettifyError(result.error)}`);
  }
  return result.data;
}

export async function loadPolicy(path: string): Promise<PolicyFile> {
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : String(error);
    throw new PolicyLoadError(`Cannot read policy file ${path}: ${message}`);
  }
  return parsePolicy(text);
}
