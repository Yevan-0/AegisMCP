import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { parseArgs } from "node:util";
import { loadEnv, revocationPath } from "../config/env.js";
import { revokeToken } from "../authz/revocation.js";

/**
 * npm run revoke -- --jti <token-id>
 *
 * Revokes an agent access token before its expiry. The token id appears as
 * "token" in the gateway's call logs. The gateway picks up the change on the
 * next request.
 */
const { values } = parseArgs({ options: { jti: { type: "string" } }, strict: true });
if (values.jti === undefined || values.jti.length === 0) {
  console.error("Usage: npm run revoke -- --jti <token-id>");
  process.exit(1);
}
const env = loadEnv();
const path = revocationPath(env);
mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
const nowSec = Math.floor(Date.now() / 1000);
// Keep the entry for the longest lifetime a token can have.
revokeToken(path, values.jti, nowSec + env.AEGIS_MAX_TOKEN_TTL_SECONDS, nowSec);
console.log(`Revoked ${values.jti} (${path}).`);
