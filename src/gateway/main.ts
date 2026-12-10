import { loadEnv } from "../config/env.js";
import { loadPublicKey } from "../crypto/keys.js";
import { readManifestLock } from "../pinning/manifest.js";
import { connectMockUpstream } from "../pinning/upstream-tools.js";
import { isIntegrityViolation } from "../pinning/verify.js";
import { loadPolicy } from "../policy/loader.js";
import { ToolRegistry } from "../policy/registry.js";
import { Throttle } from "../ratelimit/throttle.js";
import { TOOL_ARG_SCHEMAS } from "../validation/tool-args.js";
import { stderrLogger as log } from "./log.js";
import { createGatewayHttpServer } from "./server.js";
import { TrustedUpstream } from "./upstream.js";

/** Starts the gateway. Every startup check fails closed: the process exits instead of serving. */
async function main(): Promise<void> {
  const env = loadEnv();
  const policy = await loadPolicy(env.AEGIS_POLICY_PATH);
  const registry = new ToolRegistry(policy);
  const missingSchemas = registry.names().filter((name) => !TOOL_ARG_SCHEMAS.has(name));
  if (missingSchemas.length > 0) throw new Error(`No gateway argument schema for: ${missingSchemas.join(", ")}`);

  const lock = await readManifestLock(env.AEGIS_MANIFEST_LOCK_PATH);
  const agentPublicKey = await loadPublicKey(env.AEGIS_AGENT_JWT_PUBLIC_KEY_PATH);

  const upstream = new TrustedUpstream(await connectMockUpstream(env.MOCK_VARIANT, "aegis-gateway"), lock, registry, log);
  const initial = await upstream.refresh();
  const blocking = initial.violations.filter(isIntegrityViolation);
  if (blocking.length > 0) {
    await upstream.close();
    throw new Error(`Upstream manifest failed verification: ${blocking.map((v) => `${v.kind} ${v.tool}`).join(", ")}`);
  }

  const hostPort = `${env.AEGIS_GATEWAY_HOST}:${env.AEGIS_GATEWAY_PORT}`;
  const server = createGatewayHttpServer({
    upstream,
    agentPublicKey,
    tokenSettings: {
      issuer: env.AEGIS_JWT_ISSUER,
      audience: env.AEGIS_JWT_AUDIENCE,
      maxTtlSeconds: env.AEGIS_MAX_TOKEN_TTL_SECONDS,
    },
    log,
    throttle: new Throttle(policy.rate_limits),
    allowedHosts: [hostPort, `localhost:${env.AEGIS_GATEWAY_PORT}`],
  });
  server.listen(env.AEGIS_GATEWAY_PORT, env.AEGIS_GATEWAY_HOST, () => {
    log("info", "gateway.listening", { url: `http://${hostPort}/mcp`, upstreamVariant: env.MOCK_VARIANT, trustedTools: initial.trusted.length });
  });

  const shutdown = () => {
    server.close();
    void upstream.close().finally(() => process.exit(0));
  };
  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);
}

main().catch((error: unknown) => {
  log("error", "gateway.startup_failed", { error: error instanceof Error ? error.message : String(error) });
  process.exit(1);
});
