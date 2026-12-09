import { parseArgs } from "node:util";
import { loadEnv } from "../config/env.js";
import { MockVariant } from "../mock-server/tools.js";
import { buildManifestLock, readManifestLock, writeManifestLock } from "../pinning/manifest.js";
import { fetchUpstreamTools } from "../pinning/upstream-tools.js";
import { isIntegrityViolation, verifyManifest } from "../pinning/verify.js";
import { loadPolicy } from "../policy/loader.js";
import { ToolRegistry } from "../policy/registry.js";

/**
 * npm run pin            Review the upstream's tools and write policies/manifest.lock.json.
 * npm run pin:check      Verify the live upstream against the lock; exit 1 on any integrity violation.
 *
 * Writing the lock is a human attestation: "I read these definitions and they are
 * safe." That is why the full definitions are printed before the lock is written.
 */
async function main(): Promise<number> {
  const { values } = parseArgs({
    options: {
      check: { type: "boolean", default: false },
      variant: { type: "string", default: "clean" },
    },
    strict: true,
  });
  const variant = MockVariant.parse(values.variant);
  const env = loadEnv();
  const registry = new ToolRegistry(await loadPolicy(env.AEGIS_POLICY_PATH));
  const live = await fetchUpstreamTools(variant);

  if (!values.check) {
    const unregistered = live.filter((tool) => registry.lookup(tool.name).kind === "unregistered");
    if (unregistered.length > 0) {
      console.error(`Refusing to pin tools missing from the policy: ${unregistered.map((t) => t.name).join(", ")}`);
      console.error("Add and tag them in the policy file first, or remove them upstream.");
      return 1;
    }
    for (const tool of live) {
      console.log(`--- ${tool.name} ---\n${JSON.stringify(tool, null, 2)}\n`);
    }
    await writeManifestLock(env.AEGIS_MANIFEST_LOCK_PATH, buildManifestLock(live));
    console.log(`Pinned ${live.length} tools to ${env.AEGIS_MANIFEST_LOCK_PATH}. Review the diff before committing.`);
    return 0;
  }

  const lock = await readManifestLock(env.AEGIS_MANIFEST_LOCK_PATH);
  const { trusted, violations } = verifyManifest(live, lock, registry);
  for (const tool of trusted) console.log(`OK        ${tool.definition.name} (${tool.policy.tag})`);
  for (const v of violations) {
    const detail = v.kind === "MUTATED" ? ` expected ${v.expected?.slice(0, 12)}… got ${v.actual?.slice(0, 12)}…` : "";
    console.log(`${v.kind.padEnd(10)}${v.tool}${detail}`);
  }
  const blocking = violations.filter(isIntegrityViolation);
  console.log(blocking.length === 0 ? "\nManifest verified." : `\nBLOCKED: ${blocking.length} integrity violation(s).`);
  return blocking.length === 0 ? 0 : 1;
}

main().then(
  (code) => process.exit(code),
  (error: unknown) => {
    console.error(error instanceof Error ? error.message : error);
    process.exit(1);
  },
);
