import { parseArgs } from "node:util";
import { mintAgentToken } from "../authz/agent-jwt.js";
import { loadEnv } from "../config/env.js";
import { loadPrivateKey } from "../crypto/keys.js";

/**
 * npm run mint-token -- --analyst AN-0107 --case CUS-00482 [--ttl 600]
 *
 * Development stand-in for the identity provider. Prints a short-lived EdDSA
 * access token to stdout. In production the IdP mints tokens and the gateway
 * never holds this private key.
 */
const { values } = parseArgs({
  options: {
    analyst: { type: "string", default: "AN-0107" },
    case: { type: "string", default: "CUS-00482" },
    ttl: { type: "string", default: "600" },
  },
  strict: true,
});

const env = loadEnv();
const token = await mintAgentToken(
  await loadPrivateKey(env.AEGIS_AGENT_JWT_PRIVATE_KEY_PATH),
  { issuer: env.AEGIS_JWT_ISSUER, audience: env.AEGIS_JWT_AUDIENCE, maxTtlSeconds: env.AEGIS_MAX_TOKEN_TTL_SECONDS },
  { analystId: values.analyst, allowedCaseId: values.case, ttlSeconds: Number(values.ttl) },
);
process.stdout.write(`${token}\n`);
