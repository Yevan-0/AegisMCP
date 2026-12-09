import { z } from "zod";

/**
 * Environment configuration, validated once at startup. A bad value stops the
 * process instead of running with an unintended default.
 */
const Env = z.object({
  AEGIS_POLICY_PATH: z.string().min(1).default("policies/tools.policy.yaml"),
  AEGIS_MANIFEST_LOCK_PATH: z.string().min(1).default("policies/manifest.lock.json"),
});
export type Env = z.infer<typeof Env>;

export function loadEnv(source: NodeJS.ProcessEnv = process.env): Env {
  const result = Env.safeParse(source);
  if (!result.success) {
    throw new Error(`Invalid environment:\n${z.prettifyError(result.error)}`);
  }
  return result.data;
}
