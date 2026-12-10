import { createInterface } from "node:readline/promises";
import { parseArgs } from "node:util";
import { AnalystId } from "../authz/agent-jwt.js";
import { approvalsDir, loadEnv } from "../config/env.js";
import { loadPrivateKey } from "../crypto/keys.js";
import { signApproval } from "../hitl/approval-token.js";
import { listPendingIds, loadPendingForApproval, renderForApprover } from "../hitl/approver.js";
import { loadPolicy } from "../policy/loader.js";

/**
 * npm run approve -- --list
 * npm run approve -- --id <request-id> --approver AN-0300
 *
 * Shows a pending write exactly as it will execute, asks the human to type
 * APPROVE, then prints an Ed25519 approval token bound to the request id, tool
 * and argsHash. Only this CLI holds the hitl-approver private key.
 */
const { values } = parseArgs({
  options: {
    list: { type: "boolean", default: false },
    id: { type: "string" },
    approver: { type: "string" },
  },
  strict: true,
});

const env = loadEnv();
const dir = approvalsDir(env);

if (values.list) {
  const ids = listPendingIds(dir);
  console.log(ids.length === 0 ? "No pending requests." : ids.join("\n"));
  process.exit(0);
}

if (values.id === undefined || values.approver === undefined) {
  console.error("Usage: npm run approve -- --id <request-id> --approver <AN-xxxx>   (or --list)");
  process.exit(1);
}

const approverId = AnalystId.parse(values.approver);
const record = loadPendingForApproval(dir, values.id);
const now = Date.now();
if (record.expiresAtMs <= now) {
  console.error("This request has expired.");
  process.exit(1);
}
const policy = await loadPolicy(env.AEGIS_POLICY_PATH);
if (policy.hitl.require_distinct_approver && approverId === record.analystId) {
  console.error(`Refused: ${approverId} requested this action and cannot approve it (four-eyes rule).`);
  process.exit(1);
}

console.log(`${renderForApprover(record, now)}\n`);
const rl = createInterface({ input: process.stdin, output: process.stdout });
const answer = (await rl.question("Type APPROVE to sign, anything else to cancel: ")).trim();
rl.close();
if (answer !== "APPROVE") {
  console.error("Cancelled. Nothing was signed.");
  process.exit(1);
}

const token = await signApproval(
  await loadPrivateKey(env.AEGIS_APPROVER_PRIVATE_KEY_PATH),
  { ...record, requestingAnalystId: record.analystId },
  approverId,
  { audience: env.AEGIS_JWT_AUDIENCE, maxTtlSeconds: policy.hitl.approval_token_ttl_seconds },
  Date.now(),
);
console.log(`\nApproval token (valid ${policy.hitl.approval_token_ttl_seconds}s, single use):\n${token}`);
