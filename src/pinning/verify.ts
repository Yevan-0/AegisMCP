import type { Tool } from "@modelcontextprotocol/sdk/types.js";
import { CanonicalizationError } from "../crypto/canonical.js";
import type { ToolRegistry } from "../policy/registry.js";
import type { ToolPolicy } from "../policy/schema.js";
import { computeToolPin, type ManifestLock } from "./manifest.js";

/**
 * - MUTATED: pinned, but the definition hash changed (rugpull / tool poisoning).
 * - UNPINNED: the upstream offers a tool nobody reviewed (shadow tool).
 * - UNREGISTERED: pinned, but the policy does not tag it, so no control applies.
 * - DUPLICATE: the upstream lists one name twice; which copy the agent sees is undefined.
 * - MALFORMED: the definition cannot be canonicalized, so it cannot be compared to its pin.
 * - MISSING: pinned, but the upstream no longer offers it (availability, not integrity).
 */
export type ViolationKind = "MUTATED" | "UNPINNED" | "UNREGISTERED" | "DUPLICATE" | "MALFORMED" | "MISSING";

export interface Violation {
  readonly kind: ViolationKind;
  readonly tool: string;
  readonly expected?: string;
  readonly actual?: string;
}

export interface TrustedTool {
  readonly definition: Tool;
  readonly policy: ToolPolicy;
  readonly pin: string;
}

export interface ManifestVerification {
  /** Tools the gateway may expose: pinned, unchanged, registered and unique. */
  readonly trusted: readonly TrustedTool[];
  readonly violations: readonly Violation[];
}

/**
 * Compares a live tools/list result against the reviewed lock and the policy.
 * Pure function: no I/O, so tests can feed it hostile manifests directly.
 *
 * A tool is trusted only if every check passes. Any doubt removes the tool; it
 * never falls back to "probably fine".
 */
export function verifyManifest(
  liveTools: readonly Tool[],
  lock: ManifestLock,
  registry: ToolRegistry,
): ManifestVerification {
  const violations: Violation[] = [];
  const trusted: TrustedTool[] = [];
  const pins = new Map(Object.entries(lock.tools).map(([name, entry]) => [name, entry.sha256]));

  const counts = new Map<string, number>();
  for (const tool of liveTools) counts.set(tool.name, (counts.get(tool.name) ?? 0) + 1);

  const reportedDuplicates = new Set<string>();
  for (const tool of liveTools) {
    if ((counts.get(tool.name) ?? 0) > 1) {
      if (!reportedDuplicates.has(tool.name)) {
        violations.push({ kind: "DUPLICATE", tool: tool.name });
        reportedDuplicates.add(tool.name);
      }
      continue;
    }

    const expected = pins.get(tool.name);
    if (expected === undefined) {
      violations.push({ kind: "UNPINNED", tool: tool.name });
      continue;
    }

    let actual: string;
    try {
      actual = computeToolPin(tool);
    } catch (error: unknown) {
      // One hostile definition must not crash verification of the others.
      if (!(error instanceof CanonicalizationError)) throw error;
      violations.push({ kind: "MALFORMED", tool: tool.name });
      continue;
    }
    if (actual !== expected) {
      violations.push({ kind: "MUTATED", tool: tool.name, expected, actual });
      continue;
    }

    const lookup = registry.lookup(tool.name);
    if (lookup.kind === "unregistered") {
      violations.push({ kind: "UNREGISTERED", tool: tool.name });
      continue;
    }

    trusted.push({ definition: tool, policy: lookup.policy, pin: actual });
  }

  for (const name of pins.keys()) {
    if (!counts.has(name)) violations.push({ kind: "MISSING", tool: name });
  }

  return { trusted, violations };
}

/** MISSING only reduces availability; every other kind is an integrity failure. */
export function isIntegrityViolation(violation: Violation): boolean {
  return violation.kind !== "MISSING";
}
