import { readFile, writeFile } from "node:fs/promises";
import type { Tool } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { hashCanonical, SHA256_HEX } from "../crypto/hash.js";

/**
 * A pin is SHA-256 over the canonical form of the WHOLE tool definition as the
 * upstream returned it: name, title, description, inputSchema, outputSchema,
 * annotations, _meta and any field added in future spec versions.
 *
 * Pinning only some fields would leave the others as an unreviewed channel into
 * the agent's context. If the upstream adds any field, the pin breaks and a human
 * has to look.
 */
export function computeToolPin(tool: Tool): string {
  return hashCanonical(tool);
}

export const ManifestLock = z.strictObject({
  version: z.literal(1),
  algorithm: z.literal("sha256"),
  canonicalization: z.literal("RFC8785"),
  tools: z.record(z.string(), z.strictObject({ sha256: z.string().regex(SHA256_HEX) })),
});
export type ManifestLock = z.infer<typeof ManifestLock>;

export class ManifestLockError extends Error {
  override readonly name = "ManifestLockError";
}

/** Builds a lock from tool definitions. Names are sorted so the file diffs cleanly. */
export function buildManifestLock(tools: readonly Tool[]): ManifestLock {
  const sorted = [...tools].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  const entries: Record<string, { sha256: string }> = {};
  for (const tool of sorted) {
    if (Object.hasOwn(entries, tool.name)) {
      throw new ManifestLockError(`Duplicate tool name "${tool.name}": refusing to pin`);
    }
    entries[tool.name] = { sha256: computeToolPin(tool) };
  }
  return { version: 1, algorithm: "sha256", canonicalization: "RFC8785", tools: entries };
}

export async function readManifestLock(path: string): Promise<ManifestLock> {
  let raw: unknown;
  try {
    raw = JSON.parse(await readFile(path, "utf8"));
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : String(error);
    throw new ManifestLockError(`Cannot read manifest lock ${path}: ${message}`);
  }
  const result = ManifestLock.safeParse(raw);
  if (!result.success) {
    throw new ManifestLockError(`Manifest lock ${path} is malformed:\n${z.prettifyError(result.error)}`);
  }
  return result.data;
}

export async function writeManifestLock(path: string, lock: ManifestLock): Promise<void> {
  await writeFile(path, `${JSON.stringify(lock, null, 2)}\n`, "utf8");
}
