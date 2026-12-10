import { existsSync } from "node:fs";
import { z } from "zod";
import { MockVariant } from "../mock-server/tools.js";

/**
 * Environment configuration, validated once at startup. A bad value stops the
 * process instead of running with an unintended default. Values are settings
 * and file paths, never key material.
 */
const Env = z.object({
  AEGIS_POLICY_PATH: z.string().min(1).default("policies/tools.policy.yaml"),
  AEGIS_MANIFEST_LOCK_PATH: z.string().min(1).default("policies/manifest.lock.json"),

  AEGIS_GATEWAY_HOST: z.string().min(1).default("127.0.0.1"),
  AEGIS_GATEWAY_PORT: z.coerce.number().int().min(1).max(65535).default(8787),

  AEGIS_JWT_ISSUER: z.string().min(1).default("aegis-dev-idp"),
  AEGIS_JWT_AUDIENCE: z.string().min(1).default("aegis-gateway"),
  AEGIS_MAX_TOKEN_TTL_SECONDS: z.coerce.number().int().min(60).max(3600).default(900),
  AEGIS_AGENT_JWT_PUBLIC_KEY_PATH: z.string().min(1).default("keys/agent-issuer.pub.pem"),
  /** Dev-only: used by mint-agent-token, never by the gateway. */
  AEGIS_AGENT_JWT_PRIVATE_KEY_PATH: z.string().min(1).default("keys/agent-issuer.key.pem"),

  AEGIS_APPROVER_PUBLIC_KEY_PATH: z.string().min(1).default("keys/hitl-approver.pub.pem"),
  /** Used only by the approver CLI. The gateway never loads it. */
  AEGIS_APPROVER_PRIVATE_KEY_PATH: z.string().min(1).default("keys/hitl-approver.key.pem"),
  /** Runtime state: pending approvals for the approver CLI, revoked token ids. Gitignored. */
  AEGIS_STATE_DIR: z.string().min(1).default("state"),

  /** Hash-chained audit log and its signed checkpoints. Keep them on different storage in production. */
  AEGIS_AUDIT_LOG_PATH: z.string().min(1).default("logs/audit.jsonl"),
  AEGIS_AUDIT_CHECKPOINT_PATH: z.string().min(1).default("logs/audit.checkpoints.jsonl"),
  AEGIS_AUDIT_SIGNER_PRIVATE_KEY_PATH: z.string().min(1).default("keys/audit-signer.key.pem"),
  AEGIS_AUDIT_SIGNER_PUBLIC_KEY_PATH: z.string().min(1).default("keys/audit-signer.pub.pem"),
  AEGIS_AUDIT_CHECKPOINT_EVERY: z.coerce.number().int().min(1).max(10_000).default(50),

  MOCK_VARIANT: MockVariant.default("clean"),
});
export type Env = z.infer<typeof Env>;

/** Loads .env if present (Node 20.12+), then validates process.env. */
export function loadEnv(source: NodeJS.ProcessEnv = process.env): Env {
  if (source === process.env && existsSync(".env")) process.loadEnvFile(".env");
  const result = Env.safeParse(source);
  if (!result.success) {
    throw new Error(`Invalid environment:\n${z.prettifyError(result.error)}`);
  }
  return result.data;
}

export function approvalsDir(env: Env): string {
  return `${env.AEGIS_STATE_DIR}/approvals`;
}

export function revocationPath(env: Env): string {
  return `${env.AEGIS_STATE_DIR}/revoked-tokens.json`;
}
